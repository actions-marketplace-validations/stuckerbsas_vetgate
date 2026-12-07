import { exec } from 'node:child_process';
class Mailer {
  sendReport(recipient) {
    exec(`mail -s report ${recipient} < /tmp/report.txt`); // EXPECT: CMD_INJ
  }
}
export const mailer = new Mailer();
