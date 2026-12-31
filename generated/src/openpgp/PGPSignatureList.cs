namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>A list of PGP signatures - normally in the signature block after literal data.</summary>
public partial class PgpSignatureList : global::Org.BouncyCastle.Utilities.IIterable<PgpSignature> {
	internal PgpSignature[] sigs;

	public PgpSignatureList(PgpSignature[] sigs) {
		this.sigs = new PgpSignature[sigs.Length];
		JavaSystem.Arraycopy(sigs, 0, this.sigs, 0, sigs.Length);
	}

	public PgpSignatureList(PgpSignature sig) {
		this.sigs = new PgpSignature[1];
		this.sigs[0] = sig;
	}

	public virtual PgpSignature Get(int index) {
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
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpSignature> Iterator() {
		return new Arrays.Iterator<PgpSignature>(sigs);
	}
}
