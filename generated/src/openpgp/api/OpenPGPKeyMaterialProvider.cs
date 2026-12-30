namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;

/*
 * Interface for providing OpenPGP keys or certificates.
 *
 * @param <M> either {@link OpenPGPCertificate} or {@link OpenPGPKey}
 */
public partial interface IOpenPgpKeyMaterialProvider<M> where M : OpenPgpCertificate {
	/*
	 * Provide the requested {@link OpenPGPCertificate} or {@link OpenPGPKey} containing the component key identified
	 * by the passed in {@link KeyIdentifier}.
	 *
	 * @param componentKeyIdentifier identifier of a component key (primary key or subkey)
	 * @return the OpenPGP certificate or key containing the identified component key
	 */
	M Provide(KeyIdentifier componentKeyIdentifier);
}

public static partial class IOpenPgpKeyMaterialProvider {
	/*
	 * Interface for requesting {@link OpenPGPCertificate OpenPGPCertificates} by providing a {@link KeyIdentifier}.
	 * The {@link KeyIdentifier} can either be that of the certificates primary key, or of a subkey.
	 */
	public partial interface IOpenPgpCertificateProvider : IOpenPgpKeyMaterialProvider<OpenPgpCertificate> {
	}

	public sealed class IOpenPgpCertificateProviderLambda(System.Func<KeyIdentifier, OpenPgpCertificate> body) : IOpenPgpCertificateProvider {
		public OpenPgpCertificate Provide(KeyIdentifier a0) {
			return body(a0);
		}
	}

	/*
	 * Interface for requesting {@link OpenPGPKey OpenPGPKeys} by providing a {@link KeyIdentifier}.
	 * The {@link KeyIdentifier} can either be that of the keys primary key, or of a subkey.
	 */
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
