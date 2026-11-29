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

  // Real-time Password Analysis Module
  const analyzeInput = document.getElementById("analyzePassword");
  const clearBtn = document.getElementById("clearAnalyzeBtn");
  const strengthLabel = document.getElementById("strengthLabel");
  const scoreLabel = document.getElementById("scoreLabel");
  const strengthBar = document.getElementById("strengthBar");
  const reqList = document.getElementById("requirementsList");
  const recList = document.getElementById("recommendationsList");

  if (analyzeInput && strengthLabel && scoreLabel && strengthBar && reqList && recList) {
    const rules = [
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

      let score = 0;
      const missingRecs = [];

      rules.forEach((rule) => {
        const passed = rule.test(pw);
        if (passed) score += 1;
        else missingRecs.push(rule.rec);

        const li = reqList.querySelector(`[data-req="${rule.key}"]`);
        if (li) {
          li.className = `req-item ${passed ? "passed" : "failed"}`;
          const icon = li.querySelector(".req-icon");
          if (icon) icon.innerHTML = passed ? "&#10003;" : "&#10007;";
        }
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

      strengthLabel.textContent = strength;
      scoreLabel.textContent = `${score} / 5`;
      strengthBar.style.width = `${(score / 5) * 100}%`;
      strengthBar.className = `progress-fill ${cls}`;

      if (missingRecs.length === 0) {
        recList.innerHTML =
          "<li>Great job! Your password meets all 5 security requirements.</li>";
      } else {
        recList.innerHTML = missingRecs.map((r) => `<li>${r}</li>`).join("");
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
