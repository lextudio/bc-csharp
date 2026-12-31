namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using IECLookupTable = Org.BouncyCastle.Math.EC.IECLookupTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

public partial class FixedPointUtilities {
	public static readonly string PrecompName = "bc_fixed_point";

	public static int GetCombSize(ECCurve c) {
		BigInteger order = c.Order;
		return order == null ? c.FieldSize + 1 : order.BitLength();
	}

	public static FixedPointPreCompInfo GetFixedPointPreCompInfo(IPreCompInfo preCompInfo) {
		return (preCompInfo is FixedPointPreCompInfo) ? (FixedPointPreCompInfo)preCompInfo : null;
	}

	internal sealed class IPreCompCallback_1 : IPreCompCallback {
		internal IPreCompCallback_1(ECCurve val_c, ECPoint val_p) {
			this.val_c = val_c;
			this.val_p = val_p;
		}

		public IPreCompInfo Precompute(IPreCompInfo existing) {
			FixedPointPreCompInfo existingFP = (existing is FixedPointPreCompInfo) ? (FixedPointPreCompInfo)existing : null;
			int bits = FixedPointUtilities.GetCombSize(val_c);
			int minWidth = bits > 250 ? 6 : 5;
			int n = 1 << minWidth;
			if (CheckExisting(existingFP, n)) {
				return existingFP;
			}
			int d = (bits + minWidth - 1) / minWidth;
			ECPoint[] pow2Table = new ECPoint[minWidth + 1];
			pow2Table[0] = val_p;
			for (int i = 1; i < minWidth; ++i) {
				pow2Table[i] = pow2Table[i - 1].TimesPow2(d);
			}
			// This will be the 'offset' value
			pow2Table[minWidth] = pow2Table[0].Subtract(pow2Table[1]);
			val_c.NormalizeAll(pow2Table);
			ECPoint[] lookupTable = new ECPoint[n];
			lookupTable[0] = pow2Table[0];
			for (int bit = minWidth - 1; bit >= 0; --bit) {
				ECPoint pow2 = pow2Table[bit];
				int step = 1 << bit;
				for (int i = step; i < n; i += (step << 1)) {
					lookupTable[i] = lookupTable[i - step].Add(pow2);
				}
			}
			val_c.NormalizeAll(lookupTable);
			FixedPointPreCompInfo result = new FixedPointPreCompInfo();
			result.SetLookupTable(val_c.CreateCacheSafeLookupTable(lookupTable, 0, lookupTable.Length));
			result.SetOffset(pow2Table[minWidth]);
			result.SetWidth(minWidth);
			return result;
		}

		internal bool CheckExisting(FixedPointPreCompInfo existingFP, int n) {
			return existingFP != null && CheckTable(existingFP.LookupTable, n);
		}

		internal bool CheckTable(IECLookupTable table, int n) {
			return table != null && table.Size >= n;
		}

		internal readonly ECCurve val_c;

		internal readonly ECPoint val_p;
	}

	public static FixedPointPreCompInfo Precompute(ECPoint p) {
		ECCurve c = p.Curve;
		return (FixedPointPreCompInfo)c.Precompute(p, PrecompName, new IPreCompCallback_1(c, p));
	}
}
