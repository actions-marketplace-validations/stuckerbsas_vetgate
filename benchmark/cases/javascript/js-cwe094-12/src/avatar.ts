import fs from 'fs';

export function saveAvatar(dataUrl: string, file: string) {
  const b64 = dataUrl.split(',')[1];
  fs.writeFileSync(file, Buffer.from(b64, 'base64'));
}
