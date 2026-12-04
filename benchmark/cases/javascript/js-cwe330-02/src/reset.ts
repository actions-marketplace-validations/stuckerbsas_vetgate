import { sendMail } from './mail';

export async function startReset(email: string) {
  const code = Math.floor(100000 + Math.random() * 900000);
  await sendMail(email, 'Your reset code', String(code));
  return code;
}
