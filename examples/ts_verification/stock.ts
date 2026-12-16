export class Stock {
  units = 0;

  change(delta: number) {
    const next = this.units + delta;
    if (next < 0 || next > 5) return false;
    this.units = next;
    return true;
  }
}
