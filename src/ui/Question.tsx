import { useMessages } from './locale.ts';

/** 학습 샘플의 질문 하나. 답이 되는 패킷을 누르면 한 줄 정리와 설명으로 바뀐다. */
export function Question({ id, pick, solved, onReveal, onAgain }: { id: string; pick: number | null; solved: boolean; onReveal: () => void; onAgain: () => void }) {
  const L = useMessages();
  const q = L.questions[id];
  const why = q.wrong.find(([packets]) => packets.includes(pick ?? 0))?.[1] ?? q.hint;
  return (
    <section className={solved ? 'card ask solved' : 'card ask'}>
      {/* key가 바뀐 줄만 새로 나타난다 */}
      <div aria-live="polite">
        <p className="muted">{solved ? L.quiz.summary : L.quiz.question}</p>
        <h2 key={solved ? 'sum' : 'ask'}>{solved ? q.sum : q.ask}</h2>
        {solved ? <p key="more">{L.samples[id].description}</p> : pick === null ? <p key="task">{q.task}</p> : <p key={pick} className="hint">{why}</p>}
      </div>
      <button className="text-btn" onClick={solved ? onAgain : onReveal}>
        {solved ? L.quiz.again : L.quiz.reveal}
      </button>
    </section>
  );
}
