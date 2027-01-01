package io.github.majesgit.dualguard;

import android.app.Activity;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import java.util.function.Consumer;

/** The parts from which all pages are made. */
final class Ui {
    private Ui() {
    }

    static int dp(Context c, float size) {
        return Math.round(size * c.getResources().getDisplayMetrics().density);
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    static LinearLayout row(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    static LinearLayout.LayoutParams wide(Context c, int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(c, top);
        return p;
    }

    static LinearLayout.LayoutParams rest() {
        return new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
    }

    static TextView text(Context c, CharSequence text, int size, int color) {
        TextView t = new TextView(c);
        t.setText(text);
        t.setTextSize(size);
        t.setTextColor(c.getColor(color));
        return t;
    }

    static TextView title(Context c, CharSequence text, int size) {
        TextView t = text(c, text, size, R.color.text);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    static TextView oneLine(TextView t) {
        t.setSingleLine();
        t.setEllipsize(TextUtils.TruncateAt.END);
        return t;
    }

    static LinearLayout card(Context c) {
        LinearLayout l = column(c);
        l.setBackground(shape(c, c.getColor(R.color.card), 16));
        int space = dp(c, 16);
        l.setPadding(space, space, space, space);
        return l;
    }

    static GradientDrawable shape(Context c, int color, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(c, radius));
        return d;
    }

    /** A card that reacts to a tap. */
    static void clickable(View card, View.OnClickListener listener) {
        Context c = card.getContext();
        Drawable below = card.getBackground();
        int ripple = c.getColor(R.color.accent) & 0xffffff | 0x30000000;
        card.setBackground(new RippleDrawable(ColorStateList.valueOf(ripple), below, shape(c, 0xffffffff, 16)));
        card.setOnClickListener(listener);
    }

    /** main is for the one thing to do on a page. */
    static Button button(Context c, int text, boolean main, View.OnClickListener listener) {
        Button b = new Button(c, null, 0, android.R.style.Widget_DeviceDefault_Button_Borderless);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setTextColor(c.getColor(main ? R.color.on_accent : R.color.accent));
        b.setMinHeight(dp(c, 48));
        b.setPadding(dp(c, 20), 0, dp(c, 20), 0);
        Drawable below = shape(c, main ? c.getColor(R.color.accent) : c.getColor(R.color.card), 24);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x30808080), below, null));
        b.setStateListAnimator(null);
        b.setOnClickListener(listener);
        return b;
    }

    /** A line with a switch. The whole line reacts to a tap, and listener gets the wish. */
    static Switch option(LinearLayout to, int text, int top, Consumer<Boolean> listener) {
        Context c = to.getContext();
        Switch s = new Switch(c);
        s.setText(text);
        s.setTextSize(16);
        s.setTextColor(c.getColor(R.color.text));
        s.setMinHeight(dp(c, 48));
        s.setOnClickListener(v -> listener.accept(s.isChecked()));
        to.addView(s, wide(c, top));
        return s;
    }

    static View dot(Context c, int color) {
        View v = new View(c);
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.OVAL);
        d.setColor(color);
        v.setBackground(d);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(dp(c, 10), dp(c, 10));
        p.rightMargin = dp(c, 8);
        v.setLayoutParams(p);
        return v;
    }

    static void setDot(View dot, int color) {
        ((GradientDrawable) dot.getBackground()).setColor(color);
    }

    /** Shows content between the bars of the system. bottom stays there while content scrolls. */
    static void show(Activity a, View content, View bottom) {
        LinearLayout page = column(a);
        ScrollView scroll = new ScrollView(a);
        scroll.setClipToPadding(false);
        scroll.setPadding(dp(a, 16), dp(a, 8), dp(a, 16), dp(a, 24));
        scroll.addView(content);
        page.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        if (bottom != null) {
            LinearLayout.LayoutParams p = wide(a, 8);
            p.setMargins(dp(a, 16), dp(a, 8), dp(a, 16), dp(a, 16));
            page.addView(bottom, p);
        }
        edgeToEdge(a, page);
    }

    /** Newer versions of Android draw every app below the bars of the system. */
    static void edgeToEdge(Activity a, View page) {
        a.setContentView(page);
        page.setSystemUiVisibility(page.getSystemUiVisibility() | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        page.setOnApplyWindowInsetsListener((v, insets) -> {
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets i = insets.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(i.left, i.top, i.right, i.bottom);
            } else {
                v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                        insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            }
            return insets;
        });
    }
}
