import js from '@eslint/js'
import globals from 'globals'
import reactHooks from 'eslint-plugin-react-hooks'
import reactRefresh from 'eslint-plugin-react-refresh'
import tseslint from 'typescript-eslint'

export default tseslint.config(
  { ignores: ['dist', 'coverage', 'eslint.config.js'] },
  js.configs.recommended,
  ...tseslint.configs.recommendedTypeChecked,
  {
    languageOptions: {
      ecmaVersion: 2022,
      globals: { ...globals.browser, ...globals.node },
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: {
      'react-hooks': reactHooks,
      'react-refresh': reactRefresh,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      'react-refresh/only-export-components': 'off',
      '@typescript-eslint/consistent-type-imports': 'error',
      '@typescript-eslint/no-floating-promises': 'error',
    },
  },
  {
    // These panels load or reset state on mount; newer plugin releases flag that pattern.
    files: ['AccountsPanel', 'CredentialsPanel', 'ImportPanel', 'PolicyPanel', 'StatusPanel']
      .map((name) => `src/components/${name}.tsx`),
    rules: { 'react-hooks/set-state-in-effect': 'off' },
  },
  {
    // StatusPanel and ItemEditor pass callbacks to a render prop, which does not call them during render.
    files: ['src/components/StatusPanel.tsx', 'src/components/ItemEditor.tsx'],
    rules: { 'react-hooks/refs': 'off' },
  },
  {
    files: ['**/*.test.ts', '**/*.test.tsx', 'src/test/**/*.ts'],
    rules: {
      '@typescript-eslint/unbound-method': 'off',
    },
  },
)
