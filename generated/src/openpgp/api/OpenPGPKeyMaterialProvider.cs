namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;

/// <summary>Interface for providing OpenPGP keys or certificates.</summary>
/// <typeparam name="M">either <see cref="OpenPgpCertificate"/> or <see cref="OpenPgpKey"/></typeparam>
public partial interface IOpenPgpKeyMaterialProvider<M> where M : OpenPgpCertificate {
	/// <summary>
	/// Provide the requested <see cref="OpenPgpCertificate"/> or <see cref="OpenPgpKey"/> containing the component key identified
	/// by the passed in <see cref="KeyIdentifier"/>.
	/// </summary>
	/// <param name="componentKeyIdentifier">identifier of a component key (primary key or subkey)</param>
	/// <returns>the OpenPGP certificate or key containing the identified component key</returns>
	M Provide(KeyIdentifier componentKeyIdentifier);
}

public static partial class IOpenPgpKeyMaterialProvider {
	/// <summary>
	/// Interface for requesting <see cref="OpenPgpCertificate">OpenPGPCertificates</see> by providing a <see cref="KeyIdentifier"/>.
	/// The <see cref="KeyIdentifier"/> can either be that of the certificates primary key, or of a subkey.
	/// </summary>
	public partial interface IOpenPgpCertificateProvider : IOpenPgpKeyMaterialProvider<OpenPgpCertificate> {
	}

	public sealed class IOpenPgpCertificateProviderLambda(System.Func<KeyIdentifier, OpenPgpCertificate> body) : IOpenPgpCertificateProvider {
		public OpenPgpCertificate Provide(KeyIdentifier a0) {
			return body(a0);
		}
	}

	/// <summary>
	/// Interface for requesting <see cref="OpenPgpKey">OpenPGPKeys</see> by providing a <see cref="KeyIdentifier"/>.
	/// The <see cref="KeyIdentifier"/> can either be that of the keys primary key, or of a subkey.
	/// </summary>
	public partial interface IOpenPgpKeyProvider : IOpenPgpKeyMaterialProvider<OpenPgpKey> {
	}

	public sealed class IOpenPgpKeyProviderLambda(System.Func<KeyIdentifier, OpenPgpKey> body) : IOpenPgpKeyProvider {
		public OpenPgpKey Provide(KeyIdentifier a0) {
			return body(a0);
		}
	}
}

public sealed class IOpenPgpKeyMaterialProviderLambda<M>(System.Func<KeyIdentifier, M> body) : IOpenPgpKeyMaterialProvider<M> where M : OpenPgpCertificate {
	public M Provide(KeyIdentifier a0) {
		return body(a0);
	}
}
