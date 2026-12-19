import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const target = process.env.CONSOLE_URL || 'http://localhost:8000';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': { target, changeOrigin: true },
      '/install.sh': { target, changeOrigin: true },
      '/install.ps1': { target, changeOrigin: true },
      '/downloads': { target, changeOrigin: true },
    },
  },
});
