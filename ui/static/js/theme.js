/**
 * RxShield - Dark/Light Mode Theme Toggle
 * Persists user preference in localStorage
 * Shared utility for all pages (base.html, login.html, dashboard)
 */
(function() {
    'use strict';

    const STORAGE_KEY = 'rxshield-theme';

    // Apply saved theme IMMEDIATELY to prevent flash (before DOMContentLoaded)
    function applySavedThemeEarly() {
        try {
            const savedTheme = localStorage.getItem(STORAGE_KEY);
            const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
            const shouldBeDark = savedTheme === 'dark' || (!savedTheme && prefersDark);
            
            if (shouldBeDark) {
                document.documentElement.classList.add('dark-mode');
            }
        } catch(e) {}
    }
    applySavedThemeEarly();

    // Update toggle button icons (works for any toggle with class rx-theme-toggle)
    function updateToggleIcons(isDark) {
        document.querySelectorAll('.rx-theme-toggle').forEach(toggle => {
            const sunIcon = toggle.querySelector('.rx-theme-toggle__sun');
            const moonIcon = toggle.querySelector('.rx-theme-toggle__moon');
            
            if (sunIcon && moonIcon) {
                if (isDark) {
                    sunIcon.style.opacity = '0';
                    sunIcon.style.transform = 'rotate(-90deg) scale(0)';
                    moonIcon.style.opacity = '1';
                    moonIcon.style.transform = 'rotate(0) scale(1)';
                } else {
                    sunIcon.style.opacity = '1';
                    sunIcon.style.transform = 'rotate(0) scale(1)';
                    moonIcon.style.opacity = '0';
                    moonIcon.style.transform = 'rotate(90deg) scale(0)';
                }
            }
        });
    }

    // Apply theme to body and update icons
    function applyTheme(isDark) {
        document.body.classList.toggle('dark-mode', isDark);
        document.documentElement.classList.toggle('dark-mode', isDark);
        updateToggleIcons(isDark);
        
        // Update meta theme-color for mobile browsers
        const metaTheme = document.querySelector('meta[name="theme-color"]');
        if (metaTheme) {
            metaTheme.setAttribute('content', isDark ? '#0f172a' : '#005eb8');
        }
        
        try {
            localStorage.setItem(STORAGE_KEY, isDark ? 'dark' : 'light');
        } catch(e) {}
    }

    document.addEventListener('DOMContentLoaded', function() {
        // Determine initial theme state
        let savedTheme = null;
        try { savedTheme = localStorage.getItem(STORAGE_KEY); } catch(e) {}
        const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
        const isDark = savedTheme === 'dark' || (!savedTheme && prefersDark);
        
        // Apply theme and update icons
        applyTheme(isDark);

        // Bind click handlers to ALL theme toggle buttons on the page
        document.querySelectorAll('.rx-theme-toggle').forEach(toggle => {
            toggle.addEventListener('click', function(e) {
                e.preventDefault();
                const newDarkState = !document.body.classList.contains('dark-mode');
                applyTheme(newDarkState);
            });
        });

        // Listen for system theme changes
        if (window.matchMedia) {
            window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function(e) {
                try {
                    const saved = localStorage.getItem(STORAGE_KEY);
                    if (!saved) { // Only auto-switch if user hasn't set preference
                        applyTheme(e.matches);
                    }
                } catch(err) {}
            });
        }
    });

    // Expose for programmatic use
    window.RxTheme = {
        toggle: function() {
            const newDarkState = !document.body.classList.contains('dark-mode');
            applyTheme(newDarkState);
        },
        set: function(isDark) {
            applyTheme(isDark);
        },
        isDark: function() {
            return document.body.classList.contains('dark-mode');
        }
    };
})();