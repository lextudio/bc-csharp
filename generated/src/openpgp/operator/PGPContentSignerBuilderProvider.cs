namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * Provider class for {@link PGPContentSignerBuilder} instances.
 * Concrete implementations of this class can choose the cryptographic backend (BC, JCA/JCE).
 */
public abstract partial class PgpContentSignerBuilderProvider {
	protected readonly int hashAlgorithmId;

	/*
	 * Constructor.
	 *
	 * @param hashAlgorithmId ID of the hash algorithm the {@link PGPContentSignerBuilder} shall use.
	 */
	public PgpContentSignerBuilderProvider(int hashAlgorithmId) {
		this.hashAlgorithmId = hashAlgorithmId;
	}

	/*
	 * Return a new instance of the {@link PGPContentSignerBuilder} for the given signing key.
	 *
	 * @param signingKey public part of the signing key
	 * @return content signer builder
	 */
	public abstract IPgpContentSignerBuilder Get(PgpPublicKey signingKey);
}
