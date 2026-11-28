// FIXTURE-RULES: IMG_NO_ALT, CLICK_NO_KEYBOARD, SCRIPT_NO_SRI
export function Card({ open, props }: any) {
  return (
    <section>
      <img src="/a.png" /> {/* EXPECT: IMG_NO_ALT */}
      <img src="/b.png" alt={t("photo")} />
      <img {...props} />
      <div onClick={() => open(1)}>x</div> {/* EXPECT: CLICK_NO_KEYBOARD */}
      <div role="button" tabIndex={0} onClick={() => open(2)} onKeyDown={(e) => e.key === "Enter" && open(2)}>y</div>
      <button onClick={() => open(3)}>z</button>
      <script src="https://maps.example.com/api.js" /> {/* EXPECT: SCRIPT_NO_SRI */}
    </section>
  );
}
