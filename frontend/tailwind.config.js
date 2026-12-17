/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ag: {
          primary: '#00D9E8',
          secondary: '#56DCE9',
          light: '#B9F4F7',
          bg: '#F4FBFD',
          card: '#FFFFFF',
          text: '#102D3A',
          muted: '#64808C',
          border: '#D7F0F3',
          success: '#16A085',
          warning: '#F4A340',
          danger: '#E85D75',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
      },
      boxShadow: {
        soft: '0 4px 20px -2px rgba(16, 45, 58, 0.05), 0 1px 4px -1px rgba(0, 217, 232, 0.08)',
      },
    },
  },
  plugins: [],
};
