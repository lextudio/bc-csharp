namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;

public abstract partial class AbstractECLookupTable : ECLookupTable {
	public virtual ECPoint LookupVar(int index) {
		return Lookup(index);
	}

	public abstract int Size { get; }

	public abstract ECPoint Lookup(int a0);
}
