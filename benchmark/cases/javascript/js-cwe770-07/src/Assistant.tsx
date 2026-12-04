import React, { useEffect, useState } from 'react';
import { GoogleGenerativeAI } from '@google/generative-ai';

const genAI = new GoogleGenerativeAI(import.meta.env.VITE_GEMINI_KEY);

export function Assistant({ prompt }: { prompt: string }) {
  const [text, setText] = useState('');

  useEffect(() => {
    const model = genAI.getGenerativeModel({ model: 'gemini-1.5-flash' });
    model.generateContent(prompt).then((r) => setText(r.response.text()));
  }, [prompt]);

  return <p>{text}</p>;
}
