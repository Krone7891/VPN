package de.krone.vpn;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.text.InputType;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Server: Zustand des HomeServers, Dienste neu starten, „Alle Apps aktualisieren“, letztes Update zuruecknehmen, Verlauf.
 * Alles, was etwas veraendert, nur mit Fingerabdruck.
 *
 * Sicherheit: Beim ersten Mal erzeugt Android im Sicherheits-Chip einen Schluessel (Keystore, nicht auslesbar), der
 * nur nach Fingerabdruck signieren darf. Den oeffentlichen Teil meldet die App zusammen mit dem Admin-Passwort an
 * (Server: hs-update-dienst). Danach signiert sie jede Aktion nach dem Fingerabdruck – ohne Finger passiert nichts.
 * Kommt ein neuer Fingerabdruck dazu, macht Android den Schluessel ungueltig -> einmal neu mit Admin-Passwort.
 */
public class UpdateActivity extends Activity {
    static final String EXTRA_BRANCH = "branch";
    static final String EXTRA_NOTIF = "notif";
    private static final String ALIAS = "hs-update";
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newFixedThreadPool(2);
    private int cBg, cCard, cInk, cMute, cAcc, cOk, cWarn, cBad, cSoft;
    private LinearLayout root, cInfo, boxDisks, boxFailed, boxHist, cHist;
    private TextView tState, tLog, tApp, tDev, tInfo, tUndo;
    private Spinner spBr;
    private Button bRun, bFetch, bReg, bForget, bUndo, bSvc;
    private final List<String> brs = new ArrayList<>();
    private JSONArray services = new JSONArray();
    private String undoDir = "", pendingBranch = "";
    private boolean visible, running;
    private long lastInfo;

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            if (!visible) return;
            status();
            if (System.currentTimeMillis() - lastInfo > 30000) info();
            ui.postDelayed(this, running ? 2000 : 10000);
        }
    };

    @Override
    protected void onCreate(Bundle s) {
        super.onCreate(s);
        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        cBg = dark ? 0xFF0F1115 : 0xFFF4F5F8;
        cCard = dark ? 0xFF171A21 : 0xFFFFFFFF;
        cInk = dark ? 0xFFE8EAF0 : 0xFF16181D;
        cMute = dark ? 0xFF9AA3B2 : 0xFF5D6472;
        cAcc = dark ? 0xFF6F95FF : 0xFF3B6CF6;
        cOk = dark ? 0xFF36C27A : 0xFF18A058;
        cWarn = dark ? 0xFFF0A72A : 0xFFB26A00;
        cBad = dark ? 0xFFFF5C7A : 0xFFD03050;
        cSoft = dark ? 0xFF1E222B : 0xFFEEF1F6;
        getWindow().setStatusBarColor(cBg);
        getWindow().setNavigationBarColor(cBg);
        build();
        takeIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        takeIntent(i);
    }

    /** aus der Meldung „Neues Update“ → „Jetzt aktualisieren“: Branch vorwaehlen und gleich fragen */
    private void takeIntent(Intent i) {
        if (i == null) return;
        String b = i.getStringExtra(EXTRA_BRANCH);
        if (b != null && !b.isEmpty()) pendingBranch = b;
        int n = i.getIntExtra(EXTRA_NOTIF, 0);
        if (n != 0) getSystemService(NotificationManager.class).cancel(n);
        lastInfo = 0;
    }

    @Override
    protected void onResume() {
        super.onResume();
        visible = true;
        ui.removeCallbacks(tick);
        ui.post(tick);
    }

    @Override
    protected void onPause() {
        super.onPause();
        visible = false;
    }

    // ------------------------------------------------------------------ Oberflaeche
    private void build() {
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(cBg);
        sv.setFillViewport(true);
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(18), dp(16), dp(24));
        sv.addView(root);
        sv.setOnApplyWindowInsetsListener((v, in) -> {          // Android 15+: nicht unter Status-/Navigationsleiste
            int top, bot;
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets i = in.getInsets(android.view.WindowInsets.Type.systemBars());
                top = i.top;
                bot = i.bottom;
            } else {
                top = in.getSystemWindowInsetTop();
                bot = in.getSystemWindowInsetBottom();
            }
            v.setPadding(0, top, 0, bot);
            return in;
        });

        root.addView(text("Server", 24, cInk, true));
        root.addView(text("Zustand des HomeServers, Dienste, Updates für alle Apps. Was etwas verändert, geht nur mit deinem Fingerabdruck.",
                13.5f, cMute, false));

        // --- Zustand
        cInfo = card();
        cInfo.addView(text("Zustand", 12, cMute, true));
        tInfo = text("…", 14, cInk, false);
        tInfo.setLineSpacing(0, 1.15f);
        cInfo.addView(tInfo, mt(6));
        boxDisks = vbox();
        cInfo.addView(boxDisks, mt(4));
        boxFailed = vbox();
        cInfo.addView(boxFailed, mt(4));
        bSvc = button("⟳  Dienst neu starten …", false);
        bSvc.setOnClickListener(v -> pickService());
        cInfo.addView(bSvc);
        root.addView(cInfo);

        // --- Update
        LinearLayout c1 = card();
        c1.addView(text("Alle Apps aktualisieren", 12, cMute, true));
        tDev = text("…", 14, cMute, false);
        c1.addView(tDev, mt(6));
        c1.addView(text("Branch", 12, cMute, false), mt(12));
        spBr = new Spinner(this);
        spBr.setBackground(round(cSoft, 12));
        spBr.setPadding(dp(8), dp(6), dp(8), dp(6));
        c1.addView(spBr, mt(4));
        bFetch = button("↻ Neueste Branches von GitHub holen", false);
        bFetch.setOnClickListener(v -> fetch());
        c1.addView(bFetch);
        bRun = button("🔐  Alle Apps aktualisieren", true);
        bRun.setOnClickListener(v -> runUpdate());
        c1.addView(bRun);
        bUndo = button("↩  Letztes Update zurücknehmen", false);
        bUndo.setTextColor(cWarn);
        bUndo.setOnClickListener(v -> undo());
        c1.addView(bUndo);
        tUndo = text("", 12, cMute, false);
        c1.addView(tUndo, mt(4));
        bReg = button("Dieses Handy anmelden (Admin-Passwort)", true);
        bReg.setOnClickListener(v -> askPassword());
        c1.addView(bReg);
        root.addView(c1);

        // --- letzter Lauf
        LinearLayout c2 = card();
        tState = text("–", 15, cInk, true);
        c2.addView(tState);
        tApp = text("", 12.5f, cMute, false);
        c2.addView(tApp, mt(4));
        tLog = text("", 11.5f, cInk, false);
        tLog.setTypeface(Typeface.MONOSPACE);
        tLog.setTextIsSelectable(true);
        tLog.setBackground(round(cSoft, 12));
        tLog.setPadding(dp(10), dp(10), dp(10), dp(10));
        c2.addView(tLog, mt(10));
        root.addView(c2);

        // --- Verlauf
        cHist = card();
        cHist.addView(text("Verlauf", 12, cMute, true));
        boxHist = vbox();
        cHist.addView(boxHist, mt(4));
        root.addView(cHist);

        bForget = button("Dieses Handy abmelden", false);
        bForget.setTextColor(cBad);
        bForget.setOnClickListener(v -> new AlertDialog.Builder(this).setMessage("Dieses Handy abmelden? Danach braucht es wieder das Admin-Passwort und bekommt keine Server-Meldungen mehr.")
                .setPositiveButton("Abmelden", (d, w) -> forget()).setNegativeButton("Abbrechen", null).show());
        root.addView(bForget);
        setContentView(sv);
        refreshButtons();
    }

    private void refreshButtons() {
        boolean reg = !devId().isEmpty();
        bReg.setVisibility(reg ? View.GONE : View.VISIBLE);
        for (View v : new View[]{bRun, bFetch, spBr, bForget, cInfo, cHist}) v.setVisibility(reg ? View.VISIBLE : View.GONE);
        bUndo.setVisibility(reg && !undoDir.isEmpty() ? View.VISIBLE : View.GONE);
        tUndo.setVisibility(reg && !undoDir.isEmpty() ? View.VISIBLE : View.GONE);
        for (Button b : new Button[]{bRun, bUndo}) {
            b.setEnabled(!running);
            b.setAlpha(running ? 0.5f : 1f);
        }
        if (!reg) tDev.setText("Beim ersten Mal das Admin-Passwort des HomeServers eingeben – danach reicht der Fingerabdruck. "
                + "Angemeldete Handys bekommen auch Meldungen vom Server (neues Update, Warnungen, Sicherungen).");
    }

    // ------------------------------------------------------------------ Server
    private String devId() {
        return ServerMeldungen.devId(this);
    }

    private JSONObject post(String action, JSONObject body) {
        return ServerMeldungen.post(this, action, body, action.equals("fetch") ? 100000 : 20000);
    }

    private JSONObject withId() {
        JSONObject j = new JSONObject();
        put(j, "id", devId());
        return j;
    }

    private void unregistered() {
        KroneVpnService.prefs(this).edit().remove("upd_id").remove("msg_seq").apply();
        ServerMeldungen.schedule(this);
        refreshButtons();
    }

    private void status() {
        if (devId().isEmpty()) return;
        io.execute(() -> {
            JSONObject r = post("status", withId());
            ui.post(() -> showStatus(r));
        });
    }

    private void info() {
        if (devId().isEmpty()) return;
        lastInfo = System.currentTimeMillis();
        io.execute(() -> {
            JSONObject r = post("info", withId());
            ui.post(() -> showInfo(r));
        });
    }

    private void showStatus(JSONObject r) {
        if (r.optInt("_st") == 403) {                              // auf dem Server abgemeldet
            unregistered();
            tState.setText(r.optString("error"));
            return;
        }
        if (r.optInt("_st") != 200) {
            tState.setText("✘ " + r.optString("error"));
            tState.setTextColor(cBad);
            return;
        }
        tDev.setText("Angemeldet als „" + r.optString("name") + "“ · Start mit Fingerabdruck");
        setBranches(r.optJSONArray("branches"));
        JSONObject st = r.optJSONObject("state");
        running = r.optBoolean("run");
        if (st == null || !st.has("unit")) {
            tState.setText("Noch kein Update von hier gestartet.");
            tState.setTextColor(cMute);
        } else {
            boolean undo = "undo".equals(st.optString("kind"));
            String what = undo ? "Zurücknehmen" : "Update";
            if (running) {
                tState.setText("⏳ " + what + " läuft · " + st.optString("branch"));
                tState.setTextColor(cAcc);
            } else {
                boolean ok = st.optInt("rc", -1) == 0;
                tState.setText((ok ? "✔ " + what + " fertig" : "✘ " + what + " fehlgeschlagen (Fehler " + st.optInt("rc") + ")") + " · "
                        + st.optString("branch") + " · " + ago(st.optDouble("end", st.optDouble("t"))));
                tState.setTextColor(ok ? cOk : cBad);
            }
        }
        tApp.setText(r.optString("app"));
        String log = r.optString("log").trim();
        tLog.setText(log.isEmpty() ? "–" : log);
        tLog.setVisibility(log.isEmpty() ? View.GONE : View.VISIBLE);
        JSONObject u = r.optJSONObject("undo");
        undoDir = u == null ? "" : u.optString("dir");
        tUndo.setText(u == null ? "" : "Zurück auf den Stand vor: " + u.optString("info"));
        showHist(r.optJSONArray("hist"));
        refreshButtons();
        if (!pendingBranch.isEmpty() && brs.contains(pendingBranch) && !running) {
            spBr.setSelection(brs.indexOf(pendingBranch));
            pendingBranch = "";
            runUpdate();
        }
    }

    private void showInfo(JSONObject r) {
        if (r.optInt("_st") != 200) {
            tInfo.setText("✘ " + r.optString("error"));
            return;
        }
        JSONObject i = r.optJSONObject("info");
        if (i == null) return;
        StringBuilder sb = new StringBuilder();
        sb.append("🖥  ").append(i.optString("host")).append(" · läuft seit ").append(dur(i.optDouble("up")));
        JSONArray la = i.optJSONArray("load");
        if (la != null && la.length() > 0)
            sb.append("\n⚙️  Last ").append(String.format(Locale.GERMANY, "%.2f", la.optDouble(0))).append(" (").append(i.optInt("cpus")).append(" Kerne)");
        JSONObject m = i.optJSONObject("mem");
        if (m != null && m.optLong("total") > 0)
            sb.append(" · RAM ").append(gb(m.optLong("total") - m.optLong("avail"))).append(" / ").append(gb(m.optLong("total")));
        if (!i.isNull("temp")) sb.append("\n🌡  CPU ").append(Math.round(i.optDouble("temp"))).append(" °C");
        int lg = i.optInt("logins");
        if (lg > 0) sb.append("\n🔐  ").append(lg).append(" falsche Anmeldung(en) in der letzten Stunde");
        services = i.optJSONArray("services") == null ? new JSONArray() : i.optJSONArray("services");
        int act = 0;
        for (int k = 0; k < services.length(); k++) if ("active".equals(services.optJSONObject(k).optString("state"))) act++;
        sb.append("\n✅  ").append(act).append(" Dienste laufen");
        tInfo.setText(sb);

        boxDisks.removeAllViews();
        JSONArray ds = i.optJSONArray("disks");
        for (int k = 0; ds != null && k < ds.length(); k++) {
            JSONObject d = ds.optJSONObject(k);
            int pct = d.optInt("pct");
            int col = pct >= 90 ? cBad : pct >= 80 ? cWarn : cOk;
            TextView t = text("💽  " + d.optString("mount") + " · " + gb(d.optLong("size") - d.optLong("used")) + " frei von " + gb(d.optLong("size"))
                    + " (" + pct + " %)", 12.5f, cMute, false);
            boxDisks.addView(t, mt(8));
            ProgressBar pb = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            pb.setMax(100);
            pb.setProgress(pct);
            pb.setProgressTintList(ColorStateList.valueOf(col));
            pb.setProgressBackgroundTintList(ColorStateList.valueOf(cSoft));
            boxDisks.addView(pb, mt(2));
        }

        boxFailed.removeAllViews();
        JSONArray f = i.optJSONArray("failed");
        for (int k = 0; f != null && k < f.length(); k++) {
            String u = f.optString(k);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setBackground(round(0x22FF5C7A, 12));
            row.setPadding(dp(12), dp(8), dp(8), dp(8));
            TextView t = text("⚠️  " + u.replace(".service", "") + " ist ausgefallen", 13.5f, cBad, true);
            row.addView(t, new LinearLayout.LayoutParams(0, -2, 1));
            Button b = small("neu starten");
            b.setOnClickListener(v -> restart(u));
            row.addView(b);
            boxFailed.addView(row, mt(8));
        }
    }

    private void showHist(JSONArray h) {
        boxHist.removeAllViews();
        if (h == null || h.length() == 0) {
            boxHist.addView(text("Noch nichts.", 13, cMute, false), mt(4));
            return;
        }
        SimpleDateFormat df = new SimpleDateFormat("dd.MM. HH:mm", Locale.GERMANY);
        for (int k = 0; k < Math.min(h.length(), 12); k++) {
            JSONObject e = h.optJSONObject(k);
            String kind = e.optString("kind");
            boolean ok = e.optInt("rc", -1) == 0;
            String icon = kind.equals("restart") ? "⟳" : !ok ? "✘" : kind.equals("undo") ? "↩" : "✔";
            String label = kind.equals("restart") ? "Neustart" : kind.equals("undo") ? "Zurückgenommen" : "Update";
            LinearLayout row = vbox();
            row.setPadding(dp(4), dp(8), dp(4), dp(8));
            TextView t1 = text(icon + "  " + label + " · " + df.format(new Date((long) (e.optDouble("t") * 1000))) + " · " + e.optString("who"),
                    13.5f, ok ? cInk : cBad, true);
            row.addView(t1);
            TextView t2 = text(e.optString("branch") + " – " + e.optString("sum"), 12, cMute, false);
            row.addView(t2);
            if (!kind.equals("restart")) {
                long t = (long) e.optDouble("t");
                row.setOnClickListener(v -> showHistLog(t));
                row.setBackground(round(cSoft, 10));
            }
            boxHist.addView(row, mt(6));
        }
    }

    private void showHistLog(long t) {
        io.execute(() -> {
            JSONObject b = withId();
            put(b, "t", t);
            JSONObject r = post("histlog", b);
            ui.post(() -> {
                TextView tv = text(r.optInt("_st") == 200 ? r.optString("log") : "✘ " + r.optString("error"), 11, cInk, false);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setTextIsSelectable(true);
                tv.setPadding(dp(16), dp(12), dp(16), dp(12));
                ScrollView s = new ScrollView(this);
                s.addView(tv);
                new AlertDialog.Builder(this).setTitle("Protokoll").setView(s).setPositiveButton("OK", null).show();
            });
        });
    }

    private void setBranches(JSONArray a) {
        if (a == null) return;
        int sel = spBr.getSelectedItemPosition();
        String cur = sel >= 0 && sel < brs.size() ? brs.get(sel) : null;
        List<String> names = new ArrayList<>(), labels = new ArrayList<>(), heads = new ArrayList<>();
        for (int i = 0; i < a.length(); i++) {
            JSONObject b = a.optJSONObject(i);
            names.add(b.optString("name"));
            String mark = b.optBoolean("applied") ? "✓ " : "";
            heads.add(mark + b.optString("name"));
            labels.add(mark + b.optString("name") + "\n" + ago(b.optDouble("t")) + " · " + b.optString("subject")
                    + (b.optBoolean("applied") ? " · schon eingespielt" : ""));
        }
        if (names.equals(brs) && spBr.getAdapter() != null && spBr.getAdapter().getCount() == labels.size()
                && labels.equals(adLabels)) return;
        adLabels = labels;
        brs.clear();
        brs.addAll(names);
        ArrayAdapter<String> ad = new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, labels) {
            @Override
            public View getView(int p, View cv, ViewGroup parent) {
                TextView t = (TextView) super.getView(p, cv, parent);
                t.setTextColor(cInk);
                t.setText(heads.get(p));
                return t;
            }

            @Override
            public View getDropDownView(int p, View cv, ViewGroup parent) {
                TextView t = (TextView) super.getDropDownView(p, cv, parent);
                t.setPadding(dp(14), dp(10), dp(14), dp(10));
                return t;
            }
        };
        ad.setDropDownViewResource(android.R.layout.simple_list_item_1);
        spBr.setAdapter(ad);
        int k = cur == null ? 0 : Math.max(0, names.indexOf(cur));   // Standard: neuester Branch
        if (!names.isEmpty()) spBr.setSelection(k);
    }

    private List<String> adLabels = new ArrayList<>();

    private void fetch() {
        toast("Hole Stand von GitHub …");
        bFetch.setEnabled(false);
        io.execute(() -> {
            JSONObject r = post("fetch", withId());
            ui.post(() -> {
                bFetch.setEnabled(true);
                if (r.optInt("_st") == 200) {
                    adLabels = new ArrayList<>();
                    setBranches(r.optJSONArray("branches"));
                    toast("Aktuell ✓");
                } else toast("✘ " + r.optString("error"));
            });
        });
    }

    // ------------------------------------------------------------------ Anmelden (Admin-Passwort + Geraete-Schluessel)
    private void askPassword() {
        if (!canBio()) return;
        EditText pw = new EditText(this);
        pw.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        pw.setHint("Admin-Passwort");
        LinearLayout box = new LinearLayout(this);
        box.setPadding(dp(20), dp(4), dp(20), 0);
        box.addView(pw, new LinearLayout.LayoutParams(-1, -2));
        new AlertDialog.Builder(this).setTitle("Handy anmelden")
                .setMessage("Einmal das Admin-Passwort des HomeServers. Danach geht alles nur noch mit deinem Fingerabdruck.")
                .setView(box)
                .setPositiveButton("Anmelden", (d, w) -> register(pw.getText().toString()))
                .setNegativeButton("Abbrechen", null).show();
    }

    private void register(String pw) {
        io.execute(() -> {
            JSONObject r;
            try {
                String pub = newKey();
                JSONObject b = new JSONObject();
                b.put("pw", pw);
                b.put("pub", pub);
                b.put("name", Build.MANUFACTURER + " " + Build.MODEL);
                r = post("register", b);
            } catch (Exception e) {
                r = new JSONObject();
                put(r, "error", "Schlüssel konnte nicht erzeugt werden: " + e.getMessage());
            }
            JSONObject res = r;
            ui.post(() -> {
                if (res.optInt("_st") == 200 && !res.optString("id").isEmpty()) {
                    KroneVpnService.prefs(this).edit().putString("upd_id", res.optString("id")).remove("msg_seq").apply();
                    ServerMeldungen.schedule(this);
                    toast(res.optString("msg", "Angemeldet"));
                    refreshButtons();
                    status();
                    info();
                } else {
                    deleteKey();
                    new AlertDialog.Builder(this).setMessage("✘ " + res.optString("error", "Anmeldung fehlgeschlagen")).setPositiveButton("OK", null).show();
                }
            });
        });
    }

    /** neuer Schluessel im Keystore: signiert nur nach Fingerabdruck (jedes Mal), wird bei neuem Fingerabdruck ungueltig */
    private String newKey() throws Exception {
        deleteKey();
        KeyGenParameterSpec.Builder kb = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true);
        if (Build.VERSION.SDK_INT >= 30) kb.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        g.initialize(kb.build());
        return Base64.encodeToString(g.generateKeyPair().getPublic().getEncoded(), Base64.NO_WRAP);
    }

    private void deleteKey() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            ks.deleteEntry(ALIAS);
        } catch (Exception ignored) {
        }
    }

    private boolean canBio() {
        if (Build.VERSION.SDK_INT < 29) {
            msg("Der Fingerabdruck-Schutz braucht Android 10 oder neuer.");
            return false;
        }
        BiometricManager bm = getSystemService(BiometricManager.class);
        int r = Build.VERSION.SDK_INT >= 30 ? bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) : bm.canAuthenticate();
        if (r == BiometricManager.BIOMETRIC_SUCCESS) return true;
        msg(r == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ? "Bitte zuerst in den Android-Einstellungen einen Fingerabdruck einrichten."
                : "Dieses Handy hat keinen sicheren Fingerabdruck-Sensor – das geht nur damit.");
        return false;
    }

    // ------------------------------------------------------------------ Aktionen (Fingerabdruck -> Signatur)
    private void afterStart(JSONObject r, String ok) {
        if (r.optInt("_st") == 200) {
            toast(r.optString("msg", ok));
            running = true;
            refreshButtons();
            ui.removeCallbacks(tick);
            ui.postDelayed(tick, 1000);
        } else msg("✘ " + r.optString("error"));
    }

    private void runUpdate() {
        if (brs.isEmpty() || spBr.getSelectedItemPosition() < 0 || spBr.getSelectedItemPosition() >= brs.size()) {
            toast("Kein Branch – erst „Neueste Branches holen“");
            return;
        }
        String br = brs.get(spBr.getSelectedItemPosition());
        new AlertDialog.Builder(this).setTitle("Alle Apps aktualisieren?")
                .setMessage("Branch „" + br + "“ auf dem HomeServer einspielen und die Apps neu bauen.\n\nVorher wird eine Sicherung angelegt "
                        + "(„Zurücknehmen“ geht danach jederzeit). Wenn sich KroneVPN ändert, ist das VPN dabei kurz getrennt.")
                .setPositiveButton("Mit Fingerabdruck starten", (d, w) -> signed("run", br, "Alle Apps aktualisieren", "Branch " + br,
                        r -> afterStart(r, "Update läuft")))
                .setNegativeButton("Abbrechen", null).show();
    }

    private void undo() {
        if (undoDir.isEmpty()) return;
        String dir = undoDir;
        new AlertDialog.Builder(this).setTitle("Letztes Update zurücknehmen?")
                .setMessage(tUndo.getText() + "\n\nDie Dateien kommen aus der Sicherung zurück, betroffene Dienste starten neu, "
                        + "geänderte Apps werden wieder gebaut.")
                .setPositiveButton("Mit Fingerabdruck zurücknehmen", (d, w) -> signed("undo", dir, "Update zurücknehmen", "Sicherung " + dir,
                        r -> afterStart(r, "Wird zurückgenommen")))
                .setNegativeButton("Abbrechen", null).show();
    }

    private void pickService() {
        if (services.length() == 0) {
            toast("Lade Dienste …");
            info();
            return;
        }
        String[] names = new String[services.length()], labels = new String[services.length()];
        for (int k = 0; k < services.length(); k++) {
            JSONObject s = services.optJSONObject(k);
            names[k] = s.optString("name");
            String st = s.optString("state");
            labels[k] = ("failed".equals(st) ? "⚠️ " : "active".equals(st) ? "● " : "○ ") + names[k].replace(".service", "")
                    + (s.optString("desc").isEmpty() ? "" : " – " + s.optString("desc"));
        }
        new AlertDialog.Builder(this).setTitle("Welchen Dienst neu starten?")
                .setItems(labels, (d, w) -> restart(names[w]))
                .setNegativeButton("Abbrechen", null).show();
    }

    private void restart(String unit) {
        String n = unit.replace(".service", "");
        new AlertDialog.Builder(this).setMessage("„" + n + "“ neu starten?")
                .setPositiveButton("Mit Fingerabdruck", (d, w) -> signed("restart", unit, "Dienst neu starten", n, r -> {
                    if (r.optInt("_st") == 200) {
                        toast(r.optString("msg"));
                        ui.postDelayed(() -> {
                            info();
                            status();
                        }, 4000);
                    } else msg("✘ " + r.optString("error"));
                }))
                .setNegativeButton("Abbrechen", null).show();
    }

    private void forget() {
        signed("forget", "", "Handy abmelden", "Server", r -> {
            deleteKey();
            unregistered();
            toast(r.optInt("_st") == 200 ? "Abgemeldet" : "Hier abgemeldet (Server: " + r.optString("error") + ")");
            brs.clear();
            tState.setText("–");
            tLog.setText("");
        });
    }

    interface Done {
        void done(JSONObject r);
    }

    /** Einmal-Zahl holen -> Fingerabdruck -> „hs-update|aktion|geraet|einmalzahl|extra“ signieren -> senden */
    private void signed(String action, String extra, String title, String sub, Done done) {
        if (!canBio()) return;
        io.execute(() -> {
            JSONObject ch = post("challenge", withId());
            ui.post(() -> {
                if (ch.optInt("_st") != 200) {
                    if (ch.optInt("_st") == 403) unregistered();
                    msg("✘ " + ch.optString("error"));
                    return;
                }
                String nonce = ch.optString("nonce");
                Signature sig;
                try {
                    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                    ks.load(null);
                    PrivateKey k = (PrivateKey) ks.getKey(ALIAS, null);
                    if (k == null) throw new KeyPermanentlyInvalidatedException();
                    sig = Signature.getInstance("SHA256withECDSA");
                    sig.initSign(k);
                } catch (KeyPermanentlyInvalidatedException e) {
                    deleteKey();
                    unregistered();
                    msg("Seit der Anmeldung wurde ein Fingerabdruck hinzugefügt oder entfernt – aus Sicherheitsgründen bitte einmal neu mit dem Admin-Passwort anmelden.");
                    return;
                } catch (Exception e) {
                    msg("✘ Schlüssel: " + e.getMessage());
                    return;
                }
                BiometricPrompt bp = new BiometricPrompt.Builder(this)
                        .setTitle(title)
                        .setSubtitle(sub)
                        .setNegativeButton("Abbrechen", getMainExecutor(), (d, w) -> {
                        })
                        .build();
                bp.authenticate(new BiometricPrompt.CryptoObject(sig), new CancellationSignal(), getMainExecutor(),
                        new BiometricPrompt.AuthenticationCallback() {
                            @Override
                            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult res) {
                                String sigB64;
                                try {
                                    Signature s = res.getCryptoObject().getSignature();
                                    s.update(("hs-update|" + action + "|" + devId() + "|" + nonce + "|" + extra).getBytes(StandardCharsets.UTF_8));
                                    sigB64 = Base64.encodeToString(s.sign(), Base64.NO_WRAP);
                                } catch (Exception e) {
                                    msg("✘ Signieren: " + e.getMessage());
                                    return;
                                }
                                io.execute(() -> {
                                    JSONObject b = withId();
                                    put(b, "nonce", nonce);
                                    put(b, "sig", sigB64);
                                    if (action.equals("run")) put(b, "branch", extra);
                                    if (action.equals("undo")) put(b, "dir", extra);
                                    if (action.equals("restart")) put(b, "unit", extra);
                                    JSONObject r = post(action, b);
                                    ui.post(() -> done.done(r));
                                });
                            }

                            @Override
                            public void onAuthenticationError(int code, CharSequence m) {
                                if (code != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && code != BiometricPrompt.BIOMETRIC_ERROR_CANCELED)
                                    toast(String.valueOf(m));
                            }
                        });
            });
        });
    }

    // ------------------------------------------------------------------ Bausteine
    private static String ago(double t) {
        double s = System.currentTimeMillis() / 1000.0 - t;
        if (t <= 0) return "";
        if (s < 90) return "gerade eben";
        if (s < 5400) return "vor " + Math.round(s / 60) + " Min.";
        if (s < 172800) return "vor " + Math.round(s / 3600) + " Std.";
        return "vor " + Math.round(s / 86400) + " Tagen";
    }

    private static String dur(double s) {
        long m = (long) (s / 60);
        if (m < 60) return m + " Min.";
        if (m < 48 * 60) return (m / 60) + " Std. " + (m % 60) + " Min.";
        return (m / 1440) + " Tagen";
    }

    private static String gb(long b) {
        double g = b / 1e9;
        return g >= 100 ? Math.round(g) + " GB" : String.format(Locale.GERMANY, "%.1f GB", g);
    }

    private TextView text(String s, float sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private LinearLayout vbox() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private LinearLayout card() {
        LinearLayout c = vbox();
        c.setBackground(round(cCard, 18));
        c.setPadding(dp(18), dp(16), dp(18), dp(16));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(14);
        c.setLayoutParams(lp);
        return c;
    }

    private Button button(String s, boolean primary) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setTextColor(primary ? Color.WHITE : cInk);
        b.setBackground(round(primary ? cAcc : cSoft, 14));
        b.setPadding(dp(16), dp(12), dp(16), dp(12));
        b.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(10);
        b.setLayoutParams(lp);
        return b;
    }

    private Button small(String s) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(13);
        b.setTextColor(Color.WHITE);
        b.setBackground(round(cBad, 12));
        b.setPadding(dp(12), dp(4), dp(12), dp(4));
        b.setMinHeight(0);
        b.setMinimumHeight(dp(36));
        return b;
    }

    private LinearLayout.LayoutParams mt(int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, -2);
        p.topMargin = dp(top);
        return p;
    }

    private GradientDrawable round(int color, int r) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(r));
        return g;
    }

    private int dp(float v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }

    private void msg(String s) {
        new AlertDialog.Builder(this).setMessage(s).setPositiveButton("OK", null).show();
    }

    private static void put(JSONObject o, String k, Object v) {
        ServerMeldungen.put(o, k, v);
    }
}
