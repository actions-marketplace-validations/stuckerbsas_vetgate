import * as fs from 'fs';
import { join } from 'path';
export class FileService {
  private root = '/srv/files';
  async open(name: string) {
    return fs.readFileSync(join(this.root, name), 'utf8'); // EXPECT: PATH_TRAVERSAL
  }
}
