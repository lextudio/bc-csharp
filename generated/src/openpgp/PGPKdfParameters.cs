namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial class PgpKdfParameters : IPgpAlgorithmParameters {
	private readonly int m_hashAlgorithm;

	private readonly int m_symmetricWrapAlgorithm;

	public PgpKdfParameters(global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag symmetricWrapAlgorithm) {
		int hashAlgorithm_ = ((int)hashAlgorithm);
		int symmetricWrapAlgorithm_ = ((int)symmetricWrapAlgorithm);
		this.m_hashAlgorithm = hashAlgorithm_;
		this.m_symmetricWrapAlgorithm = symmetricWrapAlgorithm_;
	}

	public virtual global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag SymmetricWrapAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(m_symmetricWrapAlgorithm);
		}
	}

	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(m_hashAlgorithm);
		}
	}
}
