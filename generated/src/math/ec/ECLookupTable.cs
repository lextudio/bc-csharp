namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;

public partial interface ECLookupTable {
	int Size { get; }

	ECPoint Lookup(int index);

	ECPoint LookupVar(int index);
}
