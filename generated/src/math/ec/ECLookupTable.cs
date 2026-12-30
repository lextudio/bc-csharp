namespace Org.BouncyCastle.Math.EC;

using Sharpen;

public partial interface ECLookupTable {
	int Size { get; }

	ECPoint Lookup(int index);

	ECPoint LookupVar(int index);
}
