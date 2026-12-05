package de.krone.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Meldungen vom HomeServer aufs Handy (Dienst hs-update-dienst): neues Update auf GitHub, Update fertig/fehlgeschlagen,
 * Festplatte fast voll, Dienst ausgefallen, viele falsche Anmeldungen, Sicherungen.
 * Nur fuer Handys, die beim Server-Update angemeldet sind (Geraete-Nummer).
 *
 * Abholen: solange das VPN laeuft, wartet ein Faden im VPN-Dienst laufend auf Neues (kommt sofort);
 * sonst schaut Android etwa alle 15 Minuten nach (JobScheduler, auch nach Neustart des Handys).
 * Kein Google-Dienst noetig, die App geht direkt (am VPN vorbei) per HTTPS zum Server.
 */
public class ServerMeldungen extends JobService {
    private static final int JOB_ID = 4711;
    private static final Object LOCK = new Object();

    // ------------------------------------------------------------------ Server
    static String base(Context c) {
        try {
            String code = KroneVpnService.prefs(c).getString("code", "");
            String url = new JSONObject(Native.parse(code)).optString("url");
            String host = url.replaceFirst("^wss?://", "").split("/")[0];
            if (!host.isEmpty()) return "https://" + host;
        } catch (Throwable ignored) {
        }
        return "https://krone.dedyn.io";
    }

    static String devId(Context c) {
        return KroneVpnService.prefs(c).getString("upd_id", "");
    }

    /** POST an den Server (am VPN vorbei, ueber HTTPS 443) -> {"_st": HTTP-Status, ...} */
    static JSONObject post(Context ctx, String action, JSONObject body, int readTimeoutMs) {
        JSONObject out = new JSONObject();
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(base(ctx) + "/api/v1/hs-update/" + action).openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(readTimeoutMs);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json");
            byte[] b = body.toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = c.getOutputStream()) {
                os.write(b);
            }
            int st = c.getResponseCode();
            InputStream in = st >= 400 ? c.getErrorStream() : c.getInputStream();
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            if (in != null) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
                in.close();
            }
            String s = bo.toString("UTF-8");
            try {
                out = new JSONObject(s);
            } catch (Exception e) {
                out.put("error", st == 404 || st == 502 ? "Server-Update ist auf dem Server noch nicht eingerichtet (HTTP " + st + ")" : "HTTP " + st);
            }
            out.put("_st", st);
        } catch (Exception e) {
            put(out, "error", "Server nicht erreichbar: " + e.getMessage());
            put(out, "_st", 0);
        }
        return out;
    }

    static void put(JSONObject o, String k, Object v) {
        try {
            o.put(k, v);
        } catch (Exception ignored) {
        }
    }

    // ------------------------------------------------------------------ Abholen
    /**
     * Neue Meldungen holen und anzeigen. wait = Sekunden, die der Server auf Neues warten darf (0 = sofort antworten).
     * @return false, wenn der Server nicht erreichbar war (dann spaeter nochmal)
     */
    static boolean poll(Context c, int wait) {
        String id = devId(c);
        if (id.isEmpty()) return true;
        SharedPreferences p = KroneVpnService.prefs(c);
        long since = p.getLong("msg_seq", -1);
        JSONObject b = new JSONObject();
        put(b, "id", id);
        put(b, "since", since);
        put(b, "wait", wait);
        JSONObject r = post(c, "msgs", b, (wait + 15) * 1000);
        if (r.optInt("_st") != 200) return r.optInt("_st") == 403;     // abgemeldet: nichts mehr zu holen
        synchronized (LOCK) {
            long cur = p.getLong("msg_seq", -1);
            JSONArray a = r.optJSONArray("msgs");
            if (a != null && cur == since) {
                for (int i = 0; i < a.length(); i++) {
                    JSONObject m = a.optJSONObject(i);
                    if (m != null && m.optLong("id") > since) show(c, m);
                }
            }
            long seq = r.optLong("seq", since);
            if (seq < since) seq = -1;                                 // Server neu eingerichtet: von vorn
            if (cur == since) p.edit().putLong("msg_seq", seq).apply();
        }
        return true;
    }

    private static void show(Context c, JSONObject m) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        int prio = m.optInt("prio", 3);
        String ch = prio >= 4 ? "server_wichtig" : prio <= 2 ? "server_leise" : "server";
        nm.createNotificationChannel(new NotificationChannel("server_wichtig", "Server: Warnungen", NotificationManager.IMPORTANCE_HIGH));
        nm.createNotificationChannel(new NotificationChannel("server", "Server: Updates", NotificationManager.IMPORTANCE_DEFAULT));
        nm.createNotificationChannel(new NotificationChannel("server_leise", "Server: Berichte (leise)", NotificationManager.IMPORTANCE_LOW));
        int nid = 5000 + (int) (m.optLong("id") % 1000);
        Intent open = new Intent(c, UpdateActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(c, nid, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        String body = m.optString("body");
        Notification.Builder nb = new Notification.Builder(c, ch)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle(m.optString("title"))
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setWhen((long) (m.optDouble("t") * 1000))
                .setShowWhen(true)
                .setAutoCancel(true)
                .setContentIntent(pi);
        String act = m.optString("act");
        if (act.startsWith("update:")) {
            Intent go = new Intent(c, UpdateActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    .putExtra(UpdateActivity.EXTRA_BRANCH, act.substring(7)).putExtra(UpdateActivity.EXTRA_NOTIF, nid);
            PendingIntent gp = PendingIntent.getActivity(c, nid + 1000, go, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            nb.addAction(new Notification.Action.Builder(null, "🔐 Jetzt aktualisieren", gp).build());
        }
        try {
            nm.notify(nid, nb.build());
        } catch (SecurityException ignored) {          // Benachrichtigungen nicht erlaubt
        }
    }

    // ------------------------------------------------------------------ dauerhaft, solange das VPN laeuft
    private static Thread live;

    /** im VPN-Dienst starten: wartet laufend auf neue Meldungen (der Server haelt die Anfrage bis zu 25 s) */
    static synchronized void startLive(Context ctx) {
        if (live != null && live.isAlive()) return;
        Context c = ctx.getApplicationContext();
        live = new Thread(() -> {
            int fail = 0;
            while (!Thread.currentThread().isInterrupted()) {
                try {
                    // Bildschirm aus: nicht dauernd anfragen (sonst kommt das VPN nie in den Ruhe-Modus und das Funkmodem
                    // schlaeft nie) – dann holt der Job alle ~15 Min. die Meldungen, beim Einschalten geht es hier weiter
                    if (devId(c).isEmpty() || !bildschirmAn(c)) {
                        Thread.sleep(60_000);
                        continue;
                    }
                    if (poll(c, 25)) fail = 0;
                    else Thread.sleep(Math.min(300_000, 15_000L << Math.min(fail++, 5)));
                } catch (InterruptedException e) {
                    return;
                } catch (Throwable t) {
                    try {
                        Thread.sleep(60_000);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "server-meldungen");
        live.setDaemon(true);
        live.start();
    }

    private static boolean bildschirmAn(Context c) {
        try {
            return c.getSystemService(android.os.PowerManager.class).isInteractive();
        } catch (Throwable t) {
            return true;
        }
    }

    static synchronized void stopLive() {
        if (live != null) live.interrupt();
        live = null;
    }

    // ------------------------------------------------------------------ alle ~15 Min. (JobScheduler)
    static void schedule(Context c) {
        JobScheduler js = c.getSystemService(JobScheduler.class);
        if (devId(c).isEmpty()) {
            js.cancel(JOB_ID);
            return;
        }
        if (js.getPendingJob(JOB_ID) != null) return;
        js.schedule(new JobInfo.Builder(JOB_ID, new ComponentName(c, ServerMeldungen.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(15 * 60_000L)
                .setPersisted(true)
                .build());
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        new Thread(() -> {
            boolean ok = false;
            try {
                ok = poll(this, 0);
            } catch (Throwable ignored) {
            }
            jobFinished(params, !ok);
        }, "server-meldungen-job").start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
