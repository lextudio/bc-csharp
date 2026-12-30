namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureSubpacketGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketGenerator;

/*
 * Parameters for signature generation.
 * Some signature builders allow the user to pass in a {@link Callback}, which can be used to modify
 * {@link SignatureParameters} instances prior to signature generation.
 */
public partial class SignatureParameters {
	private int signatureType;

	private Date signatureCreationTime = new Date();

	private int signatureHashAlgorithmId;

	private ISignatureSubpacketsFunction hashedSubpacketsFunction;

	private ISignatureSubpacketsFunction unhashedSubpacketsFunction;

	private readonly int[] allowedSignatureTypes;

	private SignatureParameters(params int[] allowedSignatureTypes) {
		this.allowedSignatureTypes = allowedSignatureTypes;
	}

	/*
	 * Create default signature parameters object for a direct-key signature.
	 * When issued as a self-signature, direct-key signatures can be used to store algorithm preferences
	 * on the key, which apply to the entire certificate (including all subkeys).
	 * When issued as a third-party signature, direct-key signatures act as delegations, with which for example the
	 * web-of-trust can be built.
	 *
	 * @param policy algorithm policy
	 * @return parameters
	 * @see <a href="https://sequoia-pgp.gitlab.io/sequoia-wot/#name-certifications-and-delegati">
	 * OpenPGP Web-of-Trust</a>
	 */
	public static SignatureParameters DirectKeySignature(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.DirectKey)).SetSignatureType(PgpSignature.DirectKey).SetSignatureHashAlgorithm(policy.GetDefaultCertificationSignatureHashAlgorithm()).SetSignatureCreationTime(new Date());
	}

	/*
	 * Create default signature parameters for a key revocation signature.
	 * When issued as a self-signature, key revocation signatures can be used to revoke an entire certificate.
	 * To revoke only individual subkeys, see {@link #subkeyRevocation(OpenPGPPolicy)} instead.
	 * When issued as a third-party signature, key revocation signatures are used to revoke earlier delegation
	 * signatures.
	 *
	 * @param policy algorithm policy
	 * @return parameters
	 */
	public static SignatureParameters KeyRevocation(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.KeyRevocation)).SetSignatureType(PgpSignature.KeyRevocation).SetSignatureHashAlgorithm(policy.GetDefaultCertificationSignatureHashAlgorithm()).SetSignatureCreationTime(new Date());
	}

	/*
	 * Create a default signature parameters object for a certification signature.
	 * The default signature type is {@link PGPSignature#POSITIVE_CERTIFICATION}, but can be changed to
	 * {@link PGPSignature#DEFAULT_CERTIFICATION}, {@link PGPSignature#NO_CERTIFICATION},
	 * {@link PGPSignature#CASUAL_CERTIFICATION}.
	 * When issued as a self-signature, certifications can be used to bind user-ids to the certificate.
	 * When issued as third-party signatures, certificates act as a statement, expressing that the issuer
	 * is convinced that the user-id "belongs to" the certificate.
	 *
	 * @param policy algorithm policy
	 * @return parameters
	 */
	public static SignatureParameters Certification(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.DefaultCertification, PgpSignature.NoCertification, PgpSignature.CasualCertification, PgpSignature.PositiveCertification)).SetSignatureType(PgpSignature.PositiveCertification).SetSignatureHashAlgorithm(policy.GetDefaultCertificationSignatureHashAlgorithm()).SetSignatureCreationTime(new Date());
	}

	/*
	 * Create a default signature parameters object for a subkey binding signature.
	 *
	 * @param policy algorithm policy
	 * @return parameters
	 */
	public static SignatureParameters SubkeyBinding(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.SubkeyBinding)).SetSignatureType(PgpSignature.SubkeyBinding).SetSignatureHashAlgorithm(policy.GetDefaultCertificationSignatureHashAlgorithm()).SetSignatureCreationTime(new Date());
	}

	/*
	 * Create default signature parameters for a subkey revocation signature.
	 *
	 * @param policy algorithm policy
	 * @return parameters
	 */
	public static SignatureParameters SubkeyRevocation(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.SubkeyRevocation)).SetSignatureType(PgpSignature.SubkeyRevocation).SetSignatureHashAlgorithm(policy.GetDefaultCertificationSignatureHashAlgorithm()).SetSignatureCreationTime(new Date());
	}

	/*
	 * Create a default signature parameters object for a primary-key binding (back-sig) signature.
	 *
	 * @param policy algorithm policy
	 * @return parameters
	 */
	public static SignatureParameters PrimaryKeyBinding(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.PrimaryKeyBinding)).SetSignatureType(PgpSignature.PrimaryKeyBinding).SetSignatureHashAlgorithm(policy.GetDefaultCertificationSignatureHashAlgorithm()).SetSignatureCreationTime(new Date());
	}

	/*
	 * Create a default signature parameters object for a certification-revocation signature.
	 *
	 * @param policy algorithm policy
	 * @return parameters
	 */
	public static SignatureParameters CertificationRevocation(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.CertificationRevocation)).SetSignatureType(PgpSignature.CertificationRevocation).SetSignatureHashAlgorithm(policy.GetDefaultCertificationSignatureHashAlgorithm()).SetSignatureCreationTime(new Date());
	}

	/*
	 * Create a default signature parameters object for a data/document signature.
	 * The default signature type is {@link PGPSignature#BINARY_DOCUMENT}, but can be changed to
	 * {@link PGPSignature#CANONICAL_TEXT_DOCUMENT}.
	 *
	 * @param policy algorithm policy
	 * @return parameters
	 */
	public static SignatureParameters DataSignature(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.BinaryDocument, PgpSignature.CanonicalTextDocument)).SetSignatureType(PgpSignature.BinaryDocument).SetSignatureHashAlgorithm(policy.GetDefaultDocumentSignatureHashAlgorithm()).SetSignatureCreationTime(new Date());
	}

	/*
	 * Change the signature type of the signature to-be-generated to the given type.
	 * Depending on which factory method was used to instantiate the signature parameters object,
	 * only certain signature types are allowed. Passing an illegal signature type causes an
	 * {@link IllegalArgumentException} to be thrown.
	 *
	 * @param signatureType signature type
	 * @return parameters
	 * @throws IllegalArgumentException if an illegal signature type is passed
	 */
	public virtual SignatureParameters SetSignatureType(int signatureType) {
		if (!Arrays.Contains(allowedSignatureTypes, signatureType)) {
			throw new System.ArgumentException("Illegal signature type provided.");
		}
		this.signatureType = signatureType;
		return this;
	}

	/*
	 * Return the signature type for the signature to-be-generated.
	 *
	 * @return signature type
	 */
	public virtual int GetSignatureType() {
		return signatureType;
	}

	/*
	 * Change the creation time of the signature to-be-generated.
	 *
	 * @param signatureCreationTime signature creation time
	 * @return parameters
	 */
	public virtual SignatureParameters SetSignatureCreationTime(Date signatureCreationTime) {
		if (signatureCreationTime == null) {
			throw new System.ArgumentNullException(null, "Signature creation time cannot be null.");
		}
		this.signatureCreationTime = signatureCreationTime;
		return this;
	}

	/*
	 * Return the creation time of the signature to-be-generated.
	 *
	 * @return signature creation time
	 */
	public virtual Date GetSignatureCreationTime() {
		return signatureCreationTime;
	}

	/*
	 * Change the hash algorithm for the signature to-be-generated.
	 *
	 * @param signatureHashAlgorithmId signature hash algorithm id
	 * @return parameters
	 */
	public virtual SignatureParameters SetSignatureHashAlgorithm(int signatureHashAlgorithmId) {
		this.signatureHashAlgorithmId = signatureHashAlgorithmId;
		return this;
	}

	/*
	 * Return the hash algorithm id of the signature to-be-generated.
	 *
	 * @return hash algorithm id
	 */
	public virtual int GetSignatureHashAlgorithmId() {
		return signatureHashAlgorithmId;
	}

	/*
	 * Set a function, which is applied to the hashed subpackets area of the signature to-be-generated.
	 *
	 * @param subpacketsFunction function to apply to the hashed signature subpackets
	 * @return parameters
	 */
	public virtual SignatureParameters SetHashedSubpacketsFunction(ISignatureSubpacketsFunction subpacketsFunction) {
		this.hashedSubpacketsFunction = subpacketsFunction;
		return this;
	}

	/*
	 * Apply the hashed subpackets function set via {@link #setHashedSubpacketsFunction(SignatureSubpacketsFunction)}
	 * to the given hashed subpackets.
	 *
	 * @param hashedSubpackets hashed signature subpackets
	 * @return modified hashed subpackets
	 */
	internal virtual PgpSignatureSubpacketGenerator ApplyToHashedSubpackets(PgpSignatureSubpacketGenerator hashedSubpackets) {
		if (hashedSubpacketsFunction != null) {
			return hashedSubpacketsFunction.Apply(hashedSubpackets);
		}
		return hashedSubpackets;
	}

	/*
	 * Set a function, which is applied to the unhashed subpackets area of the signature to-be-generated.
	 *
	 * @param subpacketsFunction function to apply to the unhashed signature subpackets
	 * @return parameters
	 */
	public virtual SignatureParameters SetUnhashedSubpacketsFunction(ISignatureSubpacketsFunction subpacketsFunction) {
		this.unhashedSubpacketsFunction = subpacketsFunction;
		return this;
	}

	/*
	 * Apply the unhashed subpackets function set via {@link #setUnhashedSubpacketsFunction(SignatureSubpacketsFunction)}
	 * to the given unhashed subpackets.
	 *
	 * @param unhashedSubpackets unhashed signature subpackets
	 * @return modified unhashed subpackets
	 */
	internal virtual PgpSignatureSubpacketGenerator ApplyToUnhashedSubpackets(PgpSignatureSubpacketGenerator unhashedSubpackets) {
		if (unhashedSubpacketsFunction != null) {
			return unhashedSubpacketsFunction.Apply(unhashedSubpackets);
		}
		return unhashedSubpackets;
	}

	/*
	 * Callback, allowing the user to modify {@link SignatureParameters} before use.
	 */
	public partial interface ICallback {
		/*
		 * Apply custom changes to {@link SignatureParameters}.
		 *
		 * @param parameters parameters instance
		 * @return modified parameters, or null
		 */
		SignatureParameters Apply(SignatureParameters parameters) {
			return parameters;
		}

		public partial class Util {
			internal sealed class ICallback_1 : SignatureParameters.ICallback {
				internal ICallback_1(ISignatureSubpacketsFunction val_function) {
					this.val_function = val_function;
				}

				public SignatureParameters Apply(SignatureParameters parameters) {
					return parameters.SetHashedSubpacketsFunction(val_function);
				}

				internal readonly ISignatureSubpacketsFunction val_function;
			}

			/*
			 * Shortcut method returning a {@link Callback} which only applies the given
			 * {@link SignatureSubpacketsFunction} to the hashed signature subpacket area of a signature.
			 *
			 * @param function signature subpackets function to apply to the hashed area
			 * @return callback
			 */
			public static SignatureParameters.ICallback ModifyHashedSubpackets(ISignatureSubpacketsFunction function) {
				return new ICallback_1(function);
			}
		}
	}
}
