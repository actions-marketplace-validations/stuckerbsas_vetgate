export interface IOrderRepo {
  byStatus(status: string): Promise<unknown[]>;
}
