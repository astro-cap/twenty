import { formatToShortNumber } from '../format/formatToShortNumber';

describe('formatToShortNumber', () => {
  it.each([
    [0, '0'],
    [789.0123, '789'],
    [1234.56, '1,234.6'],
    [9999, '9,999'],
    [9999.94, '9,999.9'],
  ])('shows %d in full below 10,000', (amount, expected) => {
    expect(formatToShortNumber(amount)).toBe(expected);
  });

  it.each([
    [10000, '1万'],
    [99999, '10万'],
    [789456, '78.9万'],
    [13805000, '1,380.5万'],
    [987654321987, '98,765,432.2万'],
  ])('shows %d in 万 with at most one decimal', (amount, expected) => {
    expect(formatToShortNumber(amount)).toBe(expected);
  });

  it('switches to 万 when rounding reaches 10,000', () => {
    expect(formatToShortNumber(9999.96)).toBe('1万');
  });

  it.each([
    [-123.456, '-123.5'],
    [-9999, '-9,999'],
    [-9999.96, '-1万'],
    [-13805000, '-1,380.5万'],
  ])('keeps the sign of %d', (amount, expected) => {
    expect(formatToShortNumber(amount)).toBe(expected);
  });
});
