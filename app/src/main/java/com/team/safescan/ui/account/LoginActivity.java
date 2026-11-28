package com.team.safescan.ui.account;

import android.content.Intent;
import android.os.Bundle;
import android.util.Patterns;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import com.google.android.material.textfield.TextInputLayout;
import com.google.android.gms.tasks.Task;
import com.google.firebase.FirebaseNetworkException;
import com.google.firebase.FirebaseTooManyRequestsException;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseAuthException;
import com.google.firebase.auth.FirebaseAuthUserCollisionException;
import com.google.firebase.auth.FirebaseAuthWeakPasswordException;
import com.team.safescan.R;

public final class LoginActivity extends AppCompatActivity {
    private static final String EXTRA_MODE = "account_mode";
    private static final String EXTRA_EMAIL = "account_email";
    private static final String SIGN_IN = "sign_in", REGISTER = "register", RESET = "reset";
    private String mode;
    private EditText email, password, confirmation;
    private TextInputLayout emailField, passwordField, confirmationField;
    private TextView message;
    private boolean busy;

    @Override protected void onCreate(Bundle state) {
        getTheme().applyStyle(R.style.ThemeOverlay_SafeScan_Controls, true);
        super.onCreate(state);
        if (getSupportActionBar() != null) getSupportActionBar().hide();
        String requested = getIntent().getStringExtra(EXTRA_MODE);
        mode = REGISTER.equals(requested) ? REGISTER : RESET.equals(requested) ? RESET : SIGN_IN;
        setContentView(REGISTER.equals(mode) ? R.layout.activity_register
                : RESET.equals(mode) ? R.layout.activity_reset_password : R.layout.activity_login);
        View root = findViewById(R.id.login_root);
        ViewCompat.setOnApplyWindowInsetsListener(root, (view, insets) -> {
            Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());
            Insets ime = insets.getInsets(WindowInsetsCompat.Type.ime());
            view.setPadding(bars.left, bars.top, bars.right, Math.max(bars.bottom, ime.bottom));
            return WindowInsetsCompat.CONSUMED;
        });
        email = findViewById(R.id.login_email);
        password = findViewById(R.id.login_password);
        confirmation = findViewById(R.id.login_confirmation);
        emailField = findViewById(R.id.login_email_field);
        passwordField = findViewById(R.id.login_password_field);
        confirmationField = findViewById(R.id.login_confirmation_field);
        message = findViewById(R.id.login_message);
        if (state == null) email.setText(getIntent().getStringExtra(EXTRA_EMAIL));
        findViewById(R.id.login_back).setOnClickListener(v -> finish());
        findViewById(R.id.login_submit).setOnClickListener(v -> submit());
        View register = findViewById(R.id.login_register);
        if (register != null) register.setOnClickListener(v -> openPage(REGISTER));
        View reset = findViewById(R.id.login_reset);
        if (reset != null) reset.setOnClickListener(v -> openPage(RESET));
        clearOnEdit(email, emailField);
        clearOnEdit(password, passwordField);
        clearOnEdit(confirmation, confirmationField);
    }

    @Override protected void onResume() {
        super.onResume();
        // A successful registration returns to the account tab, not to the sign-in form.
        if (SIGN_IN.equals(mode)) {
            try { if (FirebaseAuth.getInstance().getCurrentUser() != null) finish(); }
            catch (IllegalStateException ignored) { }
        }
    }

    private void clearOnEdit(EditText input, TextInputLayout field) {
        if (input == null || field == null) return;
        input.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                field.setError(null);
                if (input == password && confirmationField != null) confirmationField.setError(null);
                if (!busy) showMessage(0, false);
            }
            @Override public void afterTextChanged(android.text.Editable s) { }
        });
    }

    private void openPage(String next) {
        if (busy) return;
        Intent intent = new Intent(this, LoginActivity.class);
        intent.putExtra(EXTRA_MODE, next);
        intent.putExtra(EXTRA_EMAIL, email.getText().toString().trim());
        startActivity(intent);
    }

    private boolean validate(String mail, String secret) {
        emailField.setError(null);
        if (passwordField != null) passwordField.setError(null);
        if (confirmationField != null) confirmationField.setError(null);
        if (mail.isEmpty() || !Patterns.EMAIL_ADDRESS.matcher(mail).matches()) {
            emailField.setError(getString(mail.isEmpty() ? R.string.ss_email_required : R.string.ss_email_invalid));
            email.requestFocus(); return false;
        }
        if (RESET.equals(mode)) return true;
        if (secret.isEmpty() || (REGISTER.equals(mode) && secret.length() < 6)) {
            passwordField.setError(getString(secret.isEmpty() ? R.string.ss_password_required : R.string.ss_password_short));
            password.requestFocus(); return false;
        }
        if (REGISTER.equals(mode)) {
            String repeated = confirmation.getText().toString();
            if (repeated.isEmpty() || !secret.equals(repeated)) {
                confirmationField.setError(getString(repeated.isEmpty() ? R.string.ss_confirmation_required : R.string.ss_confirmation_mismatch));
                confirmation.requestFocus(); return false;
            }
        }
        return true;
    }

    private void setBusy(boolean value) {
        busy = value;
        int[] ids = {R.id.login_submit, R.id.login_register, R.id.login_reset, R.id.login_back,
                R.id.login_email, R.id.login_password, R.id.login_confirmation};
        for (int id : ids) {
            View view = findViewById(id);
            if (view != null) view.setEnabled(!value);
        }
        findViewById(R.id.login_progress).setVisibility(value ? View.VISIBLE : View.GONE);
        showMessage(value ? R.string.ss_auth_wait : 0, false);
    }

    private void showMessage(int text, boolean error) {
        message.setTextColor(androidx.core.content.ContextCompat.getColor(this, error ? R.color.ss_danger : R.color.ss_text));
        message.setVisibility(text == 0 ? View.GONE : View.VISIBLE);
        if (text != 0) message.setText(text); else message.setText("");
    }

    private void submit() {
        if (busy) return;
        showMessage(0, false);
        String mail = email.getText().toString().trim();
        String secret = password == null ? "" : password.getText().toString();
        if (!validate(mail, secret)) return;
        setBusy(true);
        try {
            FirebaseAuth auth = FirebaseAuth.getInstance();
            Task<?> operation;
            if (RESET.equals(mode)) {
                auth.setLanguageCode("vi");
                operation = auth.sendPasswordResetEmail(mail);
            } else if (REGISTER.equals(mode)) {
                operation = auth.createUserWithEmailAndPassword(mail, secret);
            } else operation = auth.signInWithEmailAndPassword(mail, secret);
            operation.addOnCompleteListener(task -> {
                if (isFinishing() || isDestroyed()) return;
                setBusy(false);
                if (task.isSuccessful()) {
                    if (RESET.equals(mode)) showMessage(R.string.ss_reset_sent, false);
                    else { password.setText(""); if (confirmation != null) confirmation.setText(""); finish(); }
                } else showAuthError(task.getException());
            });
        } catch (RuntimeException e) {
            setBusy(false);
            showMessage(R.string.ss_auth_unavailable, true);
        }
    }

    private void showAuthError(Exception error) {
        String code = error instanceof FirebaseAuthException ? ((FirebaseAuthException) error).getErrorCode() : "";
        if (error instanceof FirebaseNetworkException || "ERROR_NETWORK_REQUEST_FAILED".equals(code)) {
            showMessage(R.string.ss_auth_network, true); return;
        }
        if (error instanceof FirebaseTooManyRequestsException || "ERROR_TOO_MANY_REQUESTS".equals(code) || "ERROR_QUOTA_EXCEEDED".equals(code)) {
            showMessage(R.string.ss_auth_too_many, true); return;
        }
        if (REGISTER.equals(mode) && (error instanceof FirebaseAuthUserCollisionException || "ERROR_EMAIL_ALREADY_IN_USE".equals(code))) {
            emailField.setError(getString(R.string.ss_auth_email_used)); email.requestFocus(); return;
        }
        if (REGISTER.equals(mode) && (error instanceof FirebaseAuthWeakPasswordException || "ERROR_WEAK_PASSWORD".equals(code) || "ERROR_PASSWORD_DOES_NOT_MEET_REQUIREMENTS".equals(code))) {
            passwordField.setError(getString(R.string.ss_auth_weak_password)); password.requestFocus(); return;
        }
        switch (code) {
            case "ERROR_INVALID_EMAIL":
                emailField.setError(getString(R.string.ss_email_invalid)); email.requestFocus(); return;
            case "ERROR_WRONG_PASSWORD":
                if (SIGN_IN.equals(mode)) { passwordField.setError(getString(R.string.ss_auth_wrong_password)); password.requestFocus(); return; }
                break;
            case "ERROR_INVALID_CREDENTIAL": case "ERROR_INVALID_LOGIN_CREDENTIALS": case "ERROR_USER_NOT_FOUND":
                if (RESET.equals(mode)) { showMessage(R.string.ss_reset_sent, false); return; }
                if (SIGN_IN.equals(mode)) { showMessage(R.string.ss_auth_invalid_credentials, true); return; }
                break;
            case "ERROR_USER_DISABLED":
                if (SIGN_IN.equals(mode)) { showMessage(R.string.ss_auth_disabled, true); return; }
                break;
            case "ERROR_OPERATION_NOT_ALLOWED":
                showMessage(R.string.ss_auth_unavailable, true); return;
        }
        showMessage(REGISTER.equals(mode) ? R.string.ss_register_error : RESET.equals(mode) ? R.string.ss_reset_error : R.string.ss_login_error, true);
    }
}
