namespace Org.BouncyCastle.Math.EC.Tools;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using X9ECParametersHolder = Org.BouncyCastle.Asn1.X9.X9ECParametersHolder;

public partial class F2mSqrtOptimizer {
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
					// -DM System.out.println
					JavaSystem.@out.Print(name + ":");
					ImplPrintRootZ(curve);
				}
			}
		}
	}

	public static void PrintRootZ(ECCurve curve) {
		if (!ECAlgorithms.IsF2mCurve(curve)) {
			throw new System.ArgumentException("Sqrt optimization only defined over characteristic-2 fields");
		}
		ImplPrintRootZ(curve);
	}

	private static void ImplPrintRootZ(ECCurve curve) {
		ECFieldElement z = curve.FromBigInteger(BigInteger.ValueOf(2));
		ECFieldElement rootZ = z.Sqrt();
		// -DM System.out.println
		JavaSystem.@out.Println(global::Org.BouncyCastle.Utilities.Strings.ToUpperCase(rootZ.ToBigInteger().ToString(16)));
		if (!rootZ.Square().Equals(z)) {
			throw new System.InvalidOperationException("Optimized-sqrt sanity check failed");
		}
	}

	private static List<object> EnumToList(Enumeration<object> en) {
		List<object> rv = new ArrayList<object>();
		while (en.HasMoreElements()) {
			rv.Add(en.NextElement());
		}
		return rv;
	}
}
