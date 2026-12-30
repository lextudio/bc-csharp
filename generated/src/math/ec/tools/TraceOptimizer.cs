namespace Org.BouncyCastle.Math.EC.Tools;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using Integers = Org.BouncyCastle.Utilities.Integers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using X9ECParametersHolder = Org.BouncyCastle.Asn1.X9.X9ECParametersHolder;

public partial class TraceOptimizer {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private static readonly SecureRandom R = new SecureRandom();

	public static void Main(string[] args) {
		SortedSet<object> names = new TreeSet<object>(EnumToList(Org.BouncyCastle.Sharpen.NetCollections.From(ECNamedCurveTable.Names, (Enumeration<object>)null)));
		names.AddAll(EnumToList(Org.BouncyCastle.Sharpen.NetCollections.From(CustomNamedCurves.Names, (Enumeration<object>)null)));
		Iterator<object> it = names.Iterator();
		while (it.HasNext()) {
			string name = (string)it.Next();
			X9ECParametersHolder x9 = CustomNamedCurves.GetByNameLazy(name);
			if (x9 == null) {
				x9 = ECNamedCurveTable.GetByNameLazy(name);
			}
			if (x9 != null) {
				ECCurve curve = x9.Curve;
				if (ECAlgorithms.IsF2mCurve(curve)) {
					// -DM System.out.print
					JavaSystem.@out.Print(name + ":");
					ImplPrintNonZeroTraceBits(curve);
				}
			}
		}
	}

	public static void PrintNonZeroTraceBits(ECCurve curve) {
		if (!ECAlgorithms.IsF2mCurve(curve)) {
			throw new System.ArgumentException("Trace only defined over characteristic-2 fields");
		}
		ImplPrintNonZeroTraceBits(curve);
	}

	public static void ImplPrintNonZeroTraceBits(ECCurve curve) {
		int m = curve.FieldSize;
		List<object> nonZeroTraceBits = new ArrayList<object>();
		/*
		 * Determine which of the bits contribute to the trace.
		 *
		 * See section 3.6.2 of "Guide to Elliptic Curve Cryptography" (Hankerson, Menezes, Vanstone)
		 */
		{
			for (int i = 0; i < m; ++i) {
				if (0 == (i & 1) && 0 != i) {
					if (nonZeroTraceBits.Contains(Integers.ValueOf(i >>> 1))) {
						nonZeroTraceBits.Add(Integers.ValueOf(i));
						// -DM System.out.println
						JavaSystem.@out.Print(" " + i);
					}
				}
				else {
					BigInteger zi = ONE.ShiftLeft(i);
					ECFieldElement fe = curve.FromBigInteger(zi);
					int tr = CalculateTrace(fe);
					if (tr != 0) {
						// -DM System.out.print
						nonZeroTraceBits.Add(Integers.ValueOf(i));
						JavaSystem.@out.Print(" " + i);
					}
				}
			}
			// -DM System.out.println
			JavaSystem.@out.Println();
		}
		/*
		 *  Check calculation based on the non-zero-trace bits against explicit calculation, for random field elements
		 */
		{
			for (int i = 0; i < 1000; ++i) {
				BigInteger x = new BigInteger(m, R);
				ECFieldElement fe = curve.FromBigInteger(x);
				int check = CalculateTrace(fe);
				int tr = 0;
				for (int j = 0; j < nonZeroTraceBits.Size(); ++j) {
					int bit = ((int?)nonZeroTraceBits.Get(j)).IntValue();
					if (x.TestBit(bit)) {
						tr ^= 1;
					}
				}
				if (check != tr) {
					throw new System.InvalidOperationException("Optimized-trace sanity check failed");
				}
			}
		}
	}

	private static int CalculateTrace(ECFieldElement fe) {
		//        int m = fe.getFieldSize();
		//        ECFieldElement tr = fe;
		//        for (int i = 1; i < m; ++i)
		//        {
		//            tr = tr.square().add(fe);
		//        }
		int m = fe.FieldSize;
		int k = Integers.BitLength(m) - 1;
		int mk = 1;
		ECFieldElement tr = fe;
		while (k > 0) {
			tr = tr.SquarePow(mk).Add(tr);
			mk = m >>> --k;
			if (0 != (mk & 1)) {
				tr = tr.Square().Add(fe);
			}
		}
		if (tr.IsZero) {
			return 0;
		}
		if (tr.IsOne) {
			return 1;
		}
		throw new System.InvalidOperationException("Internal error in trace calculation");
	}

	private static List<object> EnumToList(Enumeration<object> en) {
		List<object> rv = new ArrayList<object>();
		while (en.HasMoreElements()) {
			rv.Add(en.NextElement());
		}
		return rv;
	}
}
