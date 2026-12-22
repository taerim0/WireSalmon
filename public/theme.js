// 저장해 둔 테마를 첫 화면이 그려지기 전에 적용한다. 그래야 새로 고칠 때 다른 테마가 잠깐 비치지 않는다.
// 저장과 전환은 src/ui/theme.ts가 맡는다. 저장 키를 바꾸면 양쪽을 함께 바꾼다.
try {
  const saved = localStorage.getItem('wiresalmon.theme');
  if (saved === 'light' || saved === 'dark') document.documentElement.dataset.theme = saved;
} catch {
  // 저장소를 쓸 수 없는 환경에서는 시스템 설정을 따른다
}
