namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Provider class for <see cref="IPgpContentSignerBuilder"/> instances.
/// Concrete implementations of this class can choose the cryptographic backend (BC, JCA/JCE).
/// </summary>
public abstract partial class PgpContentSignerBuilderProvider {
	protected readonly int hashAlgorithmId;

	/// <summary>Constructor.</summary>
	/// <param name="hashAlgorithmId">ID of the hash algorithm the <see cref="IPgpContentSignerBuilder"/> shall use.</param>
	public PgpContentSignerBuilderProvider(int hashAlgorithmId) {
		this.hashAlgorithmId = hashAlgorithmId;
	}

	/// <summary>
	/// Return a new instance of the <see cref="IPgpContentSignerBuilder"/> for the given signing key.
	/// </summary>
	/// <param name="signingKey">public part of the signing key</param>
	/// <returns>content signer builder</returns>
	public abstract IPgpContentSignerBuilder Get(PgpPublicKey signingKey);
}
