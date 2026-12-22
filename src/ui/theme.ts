import { useEffect, useState } from 'react';

export type Theme = 'light' | 'dark';

/** public/theme.js도 같은 키를 읽는다 */
const STORAGE_KEY = 'wiresalmon.theme';
const systemDark = window.matchMedia('(prefers-color-scheme: dark)');

/** 사용자가 직접 고른 테마. 고르지 않았으면 null이고 시스템 설정을 따른다. (첫 값은 public/theme.js가 넣어 둔다) */
function chosenTheme(): Theme | null {
  const theme = document.documentElement.dataset.theme;
  return theme === 'light' || theme === 'dark' ? theme : null;
}

function applyTheme(choice: Theme | null) {
  if (choice) document.documentElement.dataset.theme = choice;
  else delete document.documentElement.dataset.theme;
  try {
    if (choice) localStorage.setItem(STORAGE_KEY, choice);
    else localStorage.removeItem(STORAGE_KEY);
  } catch {
    // 저장하지 못해도 이번 화면에서는 그대로 동작한다
  }
}

/** 지금 보이는 테마와, 반대쪽으로 바꾸는 함수 */
export function useTheme(): [Theme, () => void] {
  const [choice, setChoice] = useState(chosenTheme);
  const [system, setSystem] = useState<Theme>(systemDark.matches ? 'dark' : 'light');

  useEffect(() => {
    const update = () => setSystem(systemDark.matches ? 'dark' : 'light');
    systemDark.addEventListener('change', update);
    return () => systemDark.removeEventListener('change', update);
  }, []);

  const theme = choice ?? system;

  function toggle() {
    const next = theme === 'dark' ? 'light' : 'dark';
    // 시스템 설정과 같은 쪽으로 돌아오면 선택을 지워서 다시 시스템을 따라가게 한다
    const nextChoice = next === system ? null : next;
    applyTheme(nextChoice);
    setChoice(nextChoice);
  }

  return [theme, toggle];
}
