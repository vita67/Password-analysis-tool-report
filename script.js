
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

  // Shared password rules
  const rules = [
    {
      key: "length",
      test: (pw) => pw.length >= 8,
      rec: "Use at least 8 characters."
    },
    {
      key: "uppercase",
      test: (pw) => /[A-Z]/.test(pw),
      rec: "Include an uppercase letter (A-Z)."
    },
    {
      key: "lowercase",
      test: (pw) => /[a-z]/.test(pw),
      rec: "Include a lowercase letter (a-z)."
    },
    {
      key: "numbers",
      test: (pw) => /[0-9]/.test(pw),
      rec: "Include a number (0-9)."
    },
    {
      key: "special",
      test: (pw) => /[!@#$%^&*()_+\-=\[\]{}|;:'",.<>?/`~\\]/.test(pw),
      rec: "Include a special character."
    }
  ];

  const evaluatePassword = (pw) => {
    const results = rules.map((rule) => ({
      ...rule,
      passed: rule.test(pw)
    }));

    const score = results.filter((rule) => rule.passed).length;

    let strength = "Weak";
    let cls = "weak";

    if (score === 5) {
      strength = "Strong";
      cls = "strong";
    } else if (score >= 3) {
      strength = "Medium";
      cls = "medium";
    }

    return { results, score, strength, cls };
  };

  // Password confirmation hint
  const passwordInput =
    document.getElementById("new_password") ||
    document.getElementById("password");

  const confirmInput = document.getElementById("confirm_password");
  const matchHint = document.getElementById("matchHint");

  const updateMatchHint = () => {
    if (!passwordInput || !confirmInput || !matchHint) return;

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

  if (passwordInput && confirmInput) {
    passwordInput.addEventListener("input", updateMatchHint);
    confirmInput.addEventListener("input", updateMatchHint);
  }

  // Registration page live password analysis
  const registerForm = document.getElementById("registerForm");
  const registerPassword = document.getElementById("password");
  const registerConfirm = document.getElementById("confirm_password");
  const strengthText = document.getElementById("strengthText");
  const registerStrengthBar = document.getElementById("strengthBar");
  const strengthMessage = document.getElementById("strengthMessage");
  const registerButton = document.getElementById("registerButton");

  const checklistIds = {
    length: "lengthCheck",
    uppercase: "upperCheck",
    lowercase: "lowerCheck",
    numbers: "numberCheck",
    special: "specialCheck"
  };

  if (
    registerForm &&
    registerPassword &&
    registerConfirm &&
    strengthText &&
    registerStrengthBar
  ) {
    const updateRegistrationStrength = () => {
      const result = evaluatePassword(registerPassword.value);

      strengthText.textContent = result.strength;
      registerStrengthBar.style.width = `${result.score * 20}%`;
      registerStrengthBar.className = `strength-bar ${result.cls}`;

      result.results.forEach((rule) => {
        const item = document.getElementById(checklistIds[rule.key]);

        if (item) {
          item.classList.toggle("passed", rule.passed);
          item.classList.toggle("failed", !rule.passed);
          item.classList.toggle("pending", !registerPassword.value);
        }
      });

      if (strengthMessage) {
        strengthMessage.textContent =
          result.score === 5
            ? "Excellent! All 5 security requirements are satisfied."
            : `${5 - result.score} security requirement(s) remaining.`;
      }

      updateRegistrationButton();
    };

    const updateRegistrationButton = () => {
      const result = evaluatePassword(registerPassword.value);
      const allRulesPassed = result.score === 5;
      const passwordsMatch =
        registerConfirm.value.length > 0 &&
        registerPassword.value === registerConfirm.value;

      if (registerButton) {
        registerButton.disabled = !(allRulesPassed && passwordsMatch);
      }
    };

    registerPassword.addEventListener("input", updateRegistrationStrength);
    registerConfirm.addEventListener("input", () => {
      updateMatchHint();
      updateRegistrationButton();
    });

    registerForm.addEventListener("submit", (event) => {
      const result = evaluatePassword(registerPassword.value);
      const allRulesPassed = result.score === 5;
      const passwordsMatch =
        registerPassword.value === registerConfirm.value;

      if (!allRulesPassed || !passwordsMatch) {
        event.preventDefault();
        updateRegistrationStrength();
        updateMatchHint();

        if (strengthMessage) {
          strengthMessage.textContent = !allRulesPassed
            ? "Please satisfy all 5 password requirements."
            : "Please make sure both passwords match.";
        }
      }
    });

    updateRegistrationStrength();
  }

  // Dashboard / Analyze Password page
  const analyzeInput = document.getElementById("analyzePassword");
  const clearBtn = document.getElementById("clearAnalyzeBtn");
  const strengthLabel = document.getElementById("strengthLabel");
  const scoreLabel = document.getElementById("scoreLabel");
  const strengthBar = document.getElementById("strengthBar");
  const reqList = document.getElementById("requirementsList");
  const recList = document.getElementById("recommendationsList");

  if (
    analyzeInput &&
    strengthLabel &&
    scoreLabel &&
    strengthBar &&
    reqList &&
    recList
  ) {
    const renderAnalysis = () => {
      const pw = analyzeInput.value;

      if (!pw) {
        strengthLabel.textContent = "Not Evaluated";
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
        return;
      }

      const result = evaluatePassword(pw);
      const missingRecs = [];

      result.results.forEach((rule) => {
        if (!rule.passed) missingRecs.push(rule.rec);

        const li = reqList.querySelector(`[data-req="${rule.key}"]`);

        if (li) {
          li.className = `req-item ${rule.passed ? "passed" : "failed"}`;
          const icon = li.querySelector(".req-icon");

          if (icon) {
            icon.innerHTML = rule.passed ? "&#10003;" : "&#10007;";
          }
        }
      });

      strengthLabel.textContent = result.strength;
      scoreLabel.textContent = `${result.score} / 5`;
      strengthBar.style.width = `${result.score * 20}%`;
      strengthBar.className = `progress-fill ${result.cls}`;

      if (missingRecs.length === 0) {
        recList.innerHTML =
          "<li>Great job! Your password meets all 5 security requirements.</li>";
      } else {
        recList.innerHTML = missingRecs
          .map((recommendation) => `<li>${recommendation}</li>`)
          .join("");
      }
    };

    analyzeInput.addEventListener("input", renderAnalysis);

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        analyzeInput.value = "";
        renderAnalysis();
        analyzeInput.focus();
      });
    }
  }
});
