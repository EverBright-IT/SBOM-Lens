import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import reactHooks from 'eslint-plugin-react-hooks';
import globals from 'globals';

export default tseslint.config(
  {
    ignores: [
      '**/dist',
      '**/dist-vscode',
      'coverage',
      'node_modules',
      'apps/vscode/media',
      'apps/vscode/out',
      'apps/vscode-ocm/media',
      'apps/vscode-ocm/out',
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.{ts,tsx}'],
    languageOptions: { globals: { ...globals.browser } },
  },
  {
    files: [
      'apps/web/src/**/*.tsx',
      'apps/web/src/app/**/*.ts',
      'apps/ocm-lens/src/**/*.tsx',
      'apps/ocm-lens/src/app/**/*.ts',
    ],
    plugins: { 'react-hooks': reactHooks },
    rules: {
      'react-hooks/rules-of-hooks': 'error',
      'react-hooks/exhaustive-deps': 'warn',
    },
  },
  {
    // packages/core is framework-agnostic: no React, no state libs, no app/ui/worker
    // imports, no DOM globals. This fence keeps it extractable as a library.
    files: ['packages/core/src/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            {
              group: ['react', 'react-dom', 'react/*', 'react-dom/*', 'zustand', 'zustand/*', '@tanstack/*', 'clsx'],
              message: '@sbomlens/core must stay framework-free.',
            },
            {
              group: ['**/app/**', '**/ui/**', '**/worker/**'],
              message: '@sbomlens/core must not depend on app, ui, or worker layers.',
            },
          ],
        },
      ],
      'no-restricted-globals': [
        'error',
        'window',
        'document',
        'navigator',
        'localStorage',
        'sessionStorage',
      ],
    },
  },
  {
    // Storage goes through the HostAdapter (src/host/**) so the app works in
    // hosts without web storage (VS Code webview).
    files: ['apps/web/src/**/*.{ts,tsx}'],
    ignores: ['apps/web/src/host/**'],
    rules: {
      'no-restricted-globals': [
        'error',
        { name: 'localStorage', message: 'Use host().readPref/persistPref instead.' },
        { name: 'sessionStorage', message: 'Use host().secretGet/secretSet instead.' },
      ],
    },
  },
  {
    // SBOM Lens reads SBOMs; deliveries are OCM Lens' (apps/ocm-lens). The
    // delivery entry point of the core stays out of the SBOM Lens app and its
    // extension, so the separation gate of the build can never be crossed by
    // an import.
    files: ['apps/web/**/*.{ts,tsx,mjs}', 'apps/vscode/**/*.{ts,mjs}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          paths: [{ name: '@sbomlens/core/ocm', message: 'OCM deliveries belong to OCM Lens (apps/ocm-lens), not to SBOM Lens.' }],
        },
      ],
    },
  },
  {
    files: [
      'apps/*/scripts/**/*.mjs',
      'packages/*/scripts/**/*.mjs',
      'apps/vscode/esbuild.mjs',
      'apps/vscode-ocm/esbuild.mjs',
    ],
    languageOptions: { globals: { ...globals.node } },
  },
  {
    // Extensions and the shared shell run in the Node extension host, not a browser.
    files: [
      'apps/vscode/src/**/*.ts',
      'apps/vscode-ocm/src/**/*.ts',
      'packages/vscode-shell/src/**/*.ts',
    ],
    languageOptions: { globals: { ...globals.node } },
  },
);
