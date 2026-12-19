package io.github.raja2110.nexus;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.*;
import android.widget.*;

public final class MainActivity extends Activity {
    private LinearLayout body;

    private TextView label(String text, int size, int color) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setPadding(0, 24, 0, 24);
        body.addView(view);
        return view;
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        if ((getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) == 0)
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(0xff0b1525);
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(body);
        int gap = Math.round(24 * getResources().getDisplayMetrics().density);
        body.setPadding(gap,gap,gap,gap);
        scroll.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(scroll);
        label("N E X U S    /    OFFLINE", 14, 0xff59ebca);
        label("Check a link", 32, 0xffffffff);
        label("Inspect the destination before you open it. Paste a link or share one from another app.", 17, 0xffadbed4);
        EditText input = new EditText(this);
        input.setHint("https://example.org");
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        input.setSaveEnabled(false);
        input.setFilters(new android.text.InputFilter[]{(source,start,end,dest,a,b) ->
            dest.length() - (b-a) + end-start > 8192 ? "" : null});
        body.addView(input);
        Button check = new Button(this);
        check.setText("Check offline");
        check.setBackgroundTintList(android.content.res.ColorStateList.valueOf(0xff59ebca));
        check.setTextColor(0xff0b1525);
        body.addView(check);
        Button clear = new Button(this);
        clear.setText("Clear");
        body.addView(clear);
        TextView result = label("", 19, 0xffffffff);
        result.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        input.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s,int a,int b,int c) {}
            public void afterTextChanged(android.text.Editable s) {}
            public void onTextChanged(CharSequence s,int a,int b,int c) { result.setText(""); }
        });
        check.setOnClickListener(v -> result.setText(Link.inspect(input.getText().toString())));
        clear.setOnClickListener(v -> { input.setText(""); setIntent(new Intent()); });
        label("Privacy\nLinks stay on this device. NEXUS saves no history and makes no network requests. It checks link structure only and cannot detect every threat.", 15, 0xffadbed4);
        if (Intent.ACTION_SEND.equals(getIntent().getAction())) {
            input.setText(getIntent().getStringExtra(Intent.EXTRA_TEXT));
            setIntent(new Intent());
            check.performClick();
        }
    }
}
