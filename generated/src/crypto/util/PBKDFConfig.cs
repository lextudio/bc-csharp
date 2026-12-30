namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * Base class for PBKDF configs.
 */
public abstract partial class PbkdfConfig {
	private readonly DerObjectIdentifier algorithm;

	protected PbkdfConfig(DerObjectIdentifier algorithm) {
		this.algorithm = algorithm;
	}

	public virtual DerObjectIdentifier GetAlgorithm() {
		return algorithm;
	}
}
