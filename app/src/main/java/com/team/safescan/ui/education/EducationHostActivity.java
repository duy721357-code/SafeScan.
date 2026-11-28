package com.team.safescan.ui.education;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;

import androidx.activity.EdgeToEdge;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.team.safescan.R;
import com.google.android.material.appbar.MaterialToolbar;

/**
 * Activity vỏ bọc {@link EducationFragment} khi người dùng mở cẩm nang từ ResultActivity hoặc ReportDetailActivity.
 */
public class EducationHostActivity extends AppCompatActivity {

    public static final String EXTRA_RULE_CODE = "com.team.safescan.ui.education.EXTRA_RULE_CODE";

    public static Intent createIntent(Context context, @Nullable String ruleCode) {
        Intent intent = new Intent(context, EducationHostActivity.class);
        if (ruleCode != null) {
            intent.putExtra(EXTRA_RULE_CODE, ruleCode);
        }
        return intent;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_report_education_host);

        View rootView = findViewById(R.id.report_education_host_root);
        ViewCompat.setOnApplyWindowInsetsListener(rootView, (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        MaterialToolbar toolbar = findViewById(R.id.report_education_host_toolbar);
        toolbar.setNavigationOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });

        if (savedInstanceState == null) {
            String ruleCode = getIntent().getStringExtra(EXTRA_RULE_CODE);
            getSupportFragmentManager()
                    .beginTransaction()
                    .replace(R.id.report_education_host_container, EducationFragment.newInstance(ruleCode))
                    .commit();
        }
    }
}
