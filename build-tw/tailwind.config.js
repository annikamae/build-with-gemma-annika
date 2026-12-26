module.exports = { content: ['../public/index.html'],
darkMode: 'class',
            theme: {
                extend: {
                    colors: {
                        obsidian: {
                            50: '#0f0e14',
                            100: '#1a1823',
                            200: '#242130',
                            300: '#2e2a3d',
                            400: '#3c354e',
                            500: '#4a405f',
                            dark: '#0a090f',
                            canvas: '#0d0b15',
                        },
                        slate: {
                            50: '#232431',
                            100: '#2c2e3e',
                            200: '#383a4d',
                            border: '#474a5d',
                        },
                        severity: {
                            emerald: '#10b981',
                            cyan: '#22d3ee',
                            amber: '#f59e0b',
                            crimson: '#ef4444',
                        }
                    },
                    animation: {
                        'pulse-slow': 'pulse 4s cubic-bezier(0.4, 0, 0.6, 1) infinite',
                        'float': 'float 6s ease-in-out infinite',
                        'shimmer': 'shimmer 2.5s infinite',
                        'fade-up': 'fadeUp 0.7s ease-out forwards',
                        'scan': 'scanPulse 3s ease-in-out infinite',
                        'tilt-hover': 'tiltHover 0.4s ease-out forwards',
                    },
                    keyframes: {
                        float: {
                            '0%, 100%': { transform: 'translateY(0px)' },
                            '50%': { transform: 'translateY(-10px)' },
                        },
                        shimmer: {
                            '0%': { backgroundPosition: '-200% 0' },
                            '100%': { backgroundPosition: '200% 0' },
                        },
                        fadeUp: {
                            '0%': { opacity: '0', transform: 'translateY(20px)' },
                            '100%': { opacity: '1', transform: 'translateY(0)' },
                        },
                        scanPulse: {
                            '0%, 100%': { opacity: '0.5', transform: 'translateX(-100%)' },
                            '50%': { opacity: '1', transform: 'translateX(100%)' },
                        },
                        tiltHover: {
                            '0%': { transform: 'rotateX(0deg) rotateY(0deg) scale(1)' },
                            '100%': { transform: 'rotateX(3deg) rotateY(-3deg) scale(1.02)' },
                        }
                    }
                }
            }
        }
