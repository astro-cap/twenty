const numberFormat = new Intl.NumberFormat('en-US', {
  maximumFractionDigits: 1,
});

export const formatToShortNumber = (amount: number) =>
  Number(Math.abs(amount).toFixed(1)) < 10_000
    ? numberFormat.format(amount)
    : `${numberFormat.format(amount / 10_000)}万`;
