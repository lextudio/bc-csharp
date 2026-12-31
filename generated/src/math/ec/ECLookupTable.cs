namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;

public partial interface IECLookupTable {
	int Size { get; }

	ECPoint Lookup(int index);

	ECPoint LookupVar(int index);
}
