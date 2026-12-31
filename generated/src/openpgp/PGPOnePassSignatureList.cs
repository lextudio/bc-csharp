namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>Holder for a list of PGPOnePassSignatures</summary>
public partial class PgpOnePassSignatureList : global::Org.BouncyCastle.Utilities.IIterable<PgpOnePassSignature> {
	internal PgpOnePassSignature[] sigs;

	public PgpOnePassSignatureList(PgpOnePassSignature[] sigs) {
		this.sigs = new PgpOnePassSignature[sigs.Length];
		JavaSystem.Arraycopy(sigs, 0, this.sigs, 0, sigs.Length);
	}

	public PgpOnePassSignatureList(PgpOnePassSignature sig) {
		this.sigs = new PgpOnePassSignature[1];
		this.sigs[0] = sig;
	}

	public virtual PgpOnePassSignature Get(int index) {
		return sigs[index];
	}

	public virtual int Count {
		get {
			return sigs.Length;
		}
	}

	public virtual bool IsEmpty {
		get {
			return (sigs.Length == 0);
		}
	}

	/// <summary>Support method for Iterable where available.</summary>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpOnePassSignature> Iterator() {
		return new Arrays.Iterator<PgpOnePassSignature>(sigs);
	}
}
