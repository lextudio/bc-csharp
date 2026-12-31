namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureSubpacketGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketGenerator;

/// <summary>
/// Parameters for signature generation.
/// Some signature builders allow the user to pass in a <see cref="SignatureParameters.ICallback"/>, which can be used to modify
/// <see cref="SignatureParameters"/> instances prior to signature generation.
/// </summary>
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

	/// <summary>
	/// Create default signature parameters object for a direct-key signature.
	/// When issued as a self-signature, direct-key signatures can be used to store algorithm preferences
	/// on the key, which apply to the entire certificate (including all subkeys).
	/// When issued as a third-party signature, direct-key signatures act as delegations, with which for example the
	/// web-of-trust can be built.
	/// </summary>
	/// <param name="policy">algorithm policy</param>
	/// <returns>parameters</returns>
	/// <seealso href="https://sequoia-pgp.gitlab.io/sequoia-wot/#name-certifications-and-delegati"/>
	public static SignatureParameters DirectKeySignature(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.DirectKey)).SetSignatureType(PgpSignature.DirectKey).SetSignatureHashAlgorithm(policy.DefaultCertificationSignatureHashAlgorithm).SetSignatureCreationTime(new Date());
	}

	/// <summary>
	/// Create default signature parameters for a key revocation signature.
	/// When issued as a self-signature, key revocation signatures can be used to revoke an entire certificate.
	/// To revoke only individual subkeys, see <see cref="SignatureParameters.SubkeyRevocation"/> instead.
	/// When issued as a third-party signature, key revocation signatures are used to revoke earlier delegation
	/// signatures.
	/// </summary>
	/// <param name="policy">algorithm policy</param>
	/// <returns>parameters</returns>
	public static SignatureParameters KeyRevocation(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.KeyRevocation)).SetSignatureType(PgpSignature.KeyRevocation).SetSignatureHashAlgorithm(policy.DefaultCertificationSignatureHashAlgorithm).SetSignatureCreationTime(new Date());
	}

	/// <summary>
	/// Create a default signature parameters object for a certification signature.
	/// The default signature type is <see cref="PgpSignature.PositiveCertification"/>, but can be changed to
	/// <see cref="PgpSignature.DefaultCertification"/>, <see cref="PgpSignature.NoCertification"/>,
	/// <see cref="PgpSignature.CasualCertification"/>.
	/// When issued as a self-signature, certifications can be used to bind user-ids to the certificate.
	/// When issued as third-party signatures, certificates act as a statement, expressing that the issuer
	/// is convinced that the user-id "belongs to" the certificate.
	/// </summary>
	/// <param name="policy">algorithm policy</param>
	/// <returns>parameters</returns>
	public static SignatureParameters Certification(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.DefaultCertification, PgpSignature.NoCertification, PgpSignature.CasualCertification, PgpSignature.PositiveCertification)).SetSignatureType(PgpSignature.PositiveCertification).SetSignatureHashAlgorithm(policy.DefaultCertificationSignatureHashAlgorithm).SetSignatureCreationTime(new Date());
	}

	/// <summary>Create a default signature parameters object for a subkey binding signature.</summary>
	/// <param name="policy">algorithm policy</param>
	/// <returns>parameters</returns>
	public static SignatureParameters SubkeyBinding(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.SubkeyBinding)).SetSignatureType(PgpSignature.SubkeyBinding).SetSignatureHashAlgorithm(policy.DefaultCertificationSignatureHashAlgorithm).SetSignatureCreationTime(new Date());
	}

	/// <summary>Create default signature parameters for a subkey revocation signature.</summary>
	/// <param name="policy">algorithm policy</param>
	/// <returns>parameters</returns>
	public static SignatureParameters SubkeyRevocation(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.SubkeyRevocation)).SetSignatureType(PgpSignature.SubkeyRevocation).SetSignatureHashAlgorithm(policy.DefaultCertificationSignatureHashAlgorithm).SetSignatureCreationTime(new Date());
	}

	/// <summary>Create a default signature parameters object for a primary-key binding (back-sig) signature.</summary>
	/// <param name="policy">algorithm policy</param>
	/// <returns>parameters</returns>
	public static SignatureParameters PrimaryKeyBinding(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.PrimaryKeyBinding)).SetSignatureType(PgpSignature.PrimaryKeyBinding).SetSignatureHashAlgorithm(policy.DefaultCertificationSignatureHashAlgorithm).SetSignatureCreationTime(new Date());
	}

	/// <summary>Create a default signature parameters object for a certification-revocation signature.</summary>
	/// <param name="policy">algorithm policy</param>
	/// <returns>parameters</returns>
	public static SignatureParameters CertificationRevocation(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.CertificationRevocation)).SetSignatureType(PgpSignature.CertificationRevocation).SetSignatureHashAlgorithm(policy.DefaultCertificationSignatureHashAlgorithm).SetSignatureCreationTime(new Date());
	}

	/// <summary>
	/// Create a default signature parameters object for a data/document signature.
	/// The default signature type is <see cref="PgpSignature.BinaryDocument"/>, but can be changed to
	/// <see cref="PgpSignature.CanonicalTextDocument"/>.
	/// </summary>
	/// <param name="policy">algorithm policy</param>
	/// <returns>parameters</returns>
	public static SignatureParameters DataSignature(IOpenPgpPolicy policy) {
		return (new SignatureParameters(PgpSignature.BinaryDocument, PgpSignature.CanonicalTextDocument)).SetSignatureType(PgpSignature.BinaryDocument).SetSignatureHashAlgorithm(policy.DefaultDocumentSignatureHashAlgorithm).SetSignatureCreationTime(new Date());
	}

	/// <summary>
	/// Change the signature type of the signature to-be-generated to the given type.
	/// Depending on which factory method was used to instantiate the signature parameters object,
	/// only certain signature types are allowed. Passing an illegal signature type causes an
	/// <c>IllegalArgumentException</c> to be thrown.
	/// </summary>
	/// <param name="signatureType">signature type</param>
	/// <returns>parameters</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if an illegal signature type is passed</remarks>
	public virtual SignatureParameters SetSignatureType(int signatureType) {
		if (!Arrays.Contains(allowedSignatureTypes, signatureType)) {
			throw new System.ArgumentException("Illegal signature type provided.");
		}
		this.signatureType = signatureType;
		return this;
	}

	/// <summary>Return the signature type for the signature to-be-generated.</summary>
	/// <value>signature type</value>
	public virtual int SignatureType {
		get {
			return signatureType;
		}
	}

	/// <summary>Change the creation time of the signature to-be-generated.</summary>
	/// <param name="signatureCreationTime">signature creation time</param>
	/// <returns>parameters</returns>
	public virtual SignatureParameters SetSignatureCreationTime(Date signatureCreationTime) {
		if (signatureCreationTime == null) {
			throw new System.ArgumentNullException(null, "Signature creation time cannot be null.");
		}
		this.signatureCreationTime = signatureCreationTime;
		return this;
	}

	/// <summary>Return the creation time of the signature to-be-generated.</summary>
	/// <value>signature creation time</value>
	public virtual Date SignatureCreationTime {
		get {
			return signatureCreationTime;
		}
	}

	/// <summary>Change the hash algorithm for the signature to-be-generated.</summary>
	/// <param name="signatureHashAlgorithmId">signature hash algorithm id</param>
	/// <returns>parameters</returns>
	public virtual SignatureParameters SetSignatureHashAlgorithm(int signatureHashAlgorithmId) {
		this.signatureHashAlgorithmId = signatureHashAlgorithmId;
		return this;
	}

	/// <summary>Return the hash algorithm id of the signature to-be-generated.</summary>
	/// <value>hash algorithm id</value>
	public virtual int SignatureHashAlgorithmId {
		get {
			return signatureHashAlgorithmId;
		}
	}

	/// <summary>
	/// Set a function, which is applied to the hashed subpackets area of the signature to-be-generated.
	/// </summary>
	/// <param name="subpacketsFunction">function to apply to the hashed signature subpackets</param>
	/// <returns>parameters</returns>
	public virtual SignatureParameters SetHashedSubpacketsFunction(ISignatureSubpacketsFunction subpacketsFunction) {
		this.hashedSubpacketsFunction = subpacketsFunction;
		return this;
	}

	/// <summary>
	/// Apply the hashed subpackets function set via <see cref="SignatureParameters.SetHashedSubpacketsFunction"/>
	/// to the given hashed subpackets.
	/// </summary>
	/// <param name="hashedSubpackets">hashed signature subpackets</param>
	/// <returns>modified hashed subpackets</returns>
	internal virtual PgpSignatureSubpacketGenerator ApplyToHashedSubpackets(PgpSignatureSubpacketGenerator hashedSubpackets) {
		if (hashedSubpacketsFunction != null) {
			return hashedSubpacketsFunction.Apply(hashedSubpackets);
		}
		return hashedSubpackets;
	}

	/// <summary>
	/// Set a function, which is applied to the unhashed subpackets area of the signature to-be-generated.
	/// </summary>
	/// <param name="subpacketsFunction">function to apply to the unhashed signature subpackets</param>
	/// <returns>parameters</returns>
	public virtual SignatureParameters SetUnhashedSubpacketsFunction(ISignatureSubpacketsFunction subpacketsFunction) {
		this.unhashedSubpacketsFunction = subpacketsFunction;
		return this;
	}

	/// <summary>
	/// Apply the unhashed subpackets function set via <see cref="SignatureParameters.SetUnhashedSubpacketsFunction"/>
	/// to the given unhashed subpackets.
	/// </summary>
	/// <param name="unhashedSubpackets">unhashed signature subpackets</param>
	/// <returns>modified unhashed subpackets</returns>
	internal virtual PgpSignatureSubpacketGenerator ApplyToUnhashedSubpackets(PgpSignatureSubpacketGenerator unhashedSubpackets) {
		if (unhashedSubpacketsFunction != null) {
			return unhashedSubpacketsFunction.Apply(unhashedSubpackets);
		}
		return unhashedSubpackets;
	}

	/// <summary>Callback, allowing the user to modify <see cref="SignatureParameters"/> before use.</summary>
	public partial interface ICallback {
		/// <summary>Apply custom changes to <see cref="SignatureParameters"/>.</summary>
		/// <param name="parameters">parameters instance</param>
		/// <returns>modified parameters, or null</returns>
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

			/// <summary>
			/// Shortcut method returning a <see cref="SignatureParameters.ICallback"/> which only applies the given
			/// <see cref="ISignatureSubpacketsFunction"/> to the hashed signature subpacket area of a signature.
			/// </summary>
			/// <param name="function">signature subpackets function to apply to the hashed area</param>
			/// <returns>callback</returns>
			public static SignatureParameters.ICallback ModifyHashedSubpackets(ISignatureSubpacketsFunction function) {
				return new ICallback_1(function);
			}
		}
	}
}
