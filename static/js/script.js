document.addEventListener("DOMContentLoaded", () => {
  // Mobile navbar toggle
  const navToggle = document.getElementById("navToggle");
  const navLinks = document.getElementById("navLinks");
  if (navToggle && navLinks) {
    navToggle.addEventListener("click", () => {
      const isOpen = navLinks.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });
  }

  // Dismissible flash alerts
  document.querySelectorAll(".alert-close").forEach((btn) => {
    btn.addEventListener("click", () => {
      const alert = btn.closest(".alert");
      if (alert) alert.remove();
    });
  });

  // Show / Hide password toggles
  document.querySelectorAll(".toggle-visibility").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-target");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      btn.textContent = isHidden ? "Hide" : "Show";
    });
  });

  // Password confirmation hint (Register & Update Password)
  const passwordInput =
    document.getElementById("new_password") || document.getElementById("password");
  const confirmInput = document.getElementById("confirm_password");
  const matchHint = document.getElementById("matchHint");
  if (passwordInput && confirmInput && matchHint) {
    const updateMatchHint = () => {
      if (!confirmInput.value) {
        matchHint.textContent = "";
        return;
      }
      if (passwordInput.value === confirmInput.value) {
        matchHint.textContent = "Passwords match.";
        matchHint.style.color = "#16a34a";
      } else {
        matchHint.textContent = "Passwords do not match.";
        matchHint.style.color = "#dc2626";
      }
    };
    passwordInput.addEventListener("input", updateMatchHint);
    confirmInput.addEventListener("input", updateMatchHint);
  }

  // Shared Password Strength Rules & Real-Time Evaluator
  const PASSWORD_RULES = [
    {
      key: "length",
      test: (pw) => pw.length >= 8,
      rec: "Increase password length to at least 8 characters.",
    },
    {
      key: "uppercase",
      test: (pw) => /[A-Z]/.test(pw),
      rec: "Include uppercase letters (A-Z).",
    },
    {
      key: "lowercase",
      test: (pw) => /[a-z]/.test(pw),
      rec: "Include lowercase letters (a-z).",
    },
    {
      key: "numbers",
      test: (pw) => /[0-9]/.test(pw),
      rec: "Add numbers (0-9).",
    },
    {
      key: "special",
      test: (pw) => /[!@#$%^&*()_+\-=\[\]{}|;:'",.<>?/`~\\]/.test(pw),
      rec: "Include special characters (e.g., !, @, #, $, %).",
    },
  ];

  const evaluatePasswordStrength = (pw) => {
    let score = 0;
    const ruleResults = {};
    const missingRecs = [];

    PASSWORD_RULES.forEach((rule) => {
      const passed = rule.test(pw);
      ruleResults[rule.key] = passed;
      if (passed) score += 1;
      else missingRecs.push(rule.rec);
    });

    let strength = "Weak";
    let cls = "weak";
    if (score >= 5) {
      strength = "Strong";
      cls = "strong";
    } else if (score >= 3) {
      strength = "Medium";
      cls = "medium";
    }

    return { score, strength, cls, ruleResults, missingRecs };
  };

  const bindPasswordStrengthAnalyzer = ({
    input,
    strengthLabel,
    scoreLabel,
    strengthBar,
    reqList,
    recList,
    clearBtn,
  }) => {
    if (!input || !strengthLabel || !scoreLabel || !strengthBar || !reqList || !recList) {
      return null;
    }

    const renderAnalysis = () => {
      const pw = input.value;
      if (!pw) {
        strengthLabel.textContent = "Not Evaluated";
        strengthLabel.className = "";
        scoreLabel.textContent = "0 / 5";
        strengthBar.style.width = "0%";
        strengthBar.className = "progress-fill";

        reqList.querySelectorAll(".req-item").forEach((li) => {
          li.className = "req-item pending";
          const icon = li.querySelector(".req-icon");
          if (icon) icon.innerHTML = "&#9675;";
        });

        recList.innerHTML =
          '<li class="muted">Start typing a password to receive dynamic recommendations.</li>';
        return null;
      }

      const result = evaluatePasswordStrength(pw);

      PASSWORD_RULES.forEach((rule) => {
        const passed = result.ruleResults[rule.key];
        const li = reqList.querySelector(`[data-req="${rule.key}"]`);
        if (li) {
          li.className = `req-item ${passed ? "passed" : "failed"}`;
          const icon = li.querySelector(".req-icon");
          if (icon) icon.innerHTML = passed ? "&#10003;" : "&#10007;";
        }
      });

      strengthLabel.textContent = result.strength;
      strengthLabel.className = `strength-${result.cls}`;
      scoreLabel.textContent = `${result.score} / 5`;
      strengthBar.style.width = `${(result.score / 5) * 100}%`;
      strengthBar.className = `progress-fill ${result.cls}`;

      if (result.missingRecs.length === 0) {
        recList.innerHTML =
          "<li>Great job! Your password meets all 5 security requirements.</li>";
      } else {
        recList.innerHTML = result.missingRecs.map((r) => `<li>${r}</li>`).join("");
      }

      return result;
    };

    input.addEventListener("input", renderAnalysis);

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        input.value = "";
        renderAnalysis();
        input.focus();
      });
    }

    // Render initial state if input already has a value
    if (input.value) {
      renderAnalysis();
    }

    return renderAnalysis;
  };

  // Dashboard Password Analyzer Page
  bindPasswordStrengthAnalyzer({
    input: document.getElementById("analyzePassword"),
    strengthLabel: document.getElementById("strengthLabel"),
    scoreLabel: document.getElementById("scoreLabel"),
    strengthBar: document.getElementById("strengthBar"),
    reqList: document.getElementById("requirementsList"),
    recList: document.getElementById("recommendationsList"),
    clearBtn: document.getElementById("clearAnalyzeBtn"),
  });

  // Registration Page Live Password Strength Checker & Validation
  const registerForm = document.getElementById("registerForm");
  const regPasswordInput = document.getElementById("password");
  const regValidationAlert = document.getElementById("regValidationAlert");

  if (registerForm && regPasswordInput) {
    bindPasswordStrengthAnalyzer({
      input: regPasswordInput,
      strengthLabel: document.getElementById("regStrengthLabel"),
      scoreLabel: document.getElementById("regScoreLabel"),
      strengthBar: document.getElementById("regStrengthBar"),
      reqList: document.getElementById("regRequirementsList"),
      recList: document.getElementById("regRecommendationsList"),
    });

    const hideValidationAlert = () => {
      if (regValidationAlert) {
        regValidationAlert.hidden = true;
        regValidationAlert.textContent = "";
      }
    };

    regPasswordInput.addEventListener("input", hideValidationAlert);
    if (confirmInput) {
      confirmInput.addEventListener("input", hideValidationAlert);
    }

    registerForm.addEventListener("submit", (event) => {
      const pw = regPasswordInput.value;
      const confirmPw = confirmInput ? confirmInput.value : "";
      const result = evaluatePasswordStrength(pw);
      const messages = [];

      if (result.score < 5) {
        messages.push(
          "Password must meet all 5 security requirements before registering."
        );
      }
      if (pw !== confirmPw) {
        messages.push("Password and Confirm Password must match.");
      }

      if (messages.length > 0) {
        event.preventDefault();
        if (regValidationAlert) {
          regValidationAlert.textContent = messages.join(" ");
          regValidationAlert.hidden = false;
        }
        if (result.score < 5) {
          regPasswordInput.focus();
        } else if (confirmInput) {
          confirmInput.focus();
        }
      }
    });
  }
});
