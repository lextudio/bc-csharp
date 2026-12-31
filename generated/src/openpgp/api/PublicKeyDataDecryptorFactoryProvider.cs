namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using IPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPublicKeyDataDecryptorFactory;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;

/// <summary>
/// Provider of <see cref="IPublicKeyDataDecryptorFactory"/> instances for secret keys whose private key material
/// BC cannot use directly - most importantly keys marked
/// <see cref="SecretKeyPacket.UsageExternal"/> because they live on a hardware token.
/// </summary>
/// <remarks>
/// <para>
/// Register an implementation with
/// <see cref="OpenPgpMessageProcessor.AddPublicKeyDataDecryptorFactoryProvider"/>
/// to let the high-level API decrypt messages addressed to such a key.
/// </para><para>
/// This interface lives in the <c>api</c> package rather than in <c>operator</c> because it is
/// expressed in terms of the high-level <see cref="OpenPgpKey"/> and <see cref="IKeyPassphraseProvider"/> types, which
/// are themselves layered on top of <c>operator</c>.</para>
/// </remarks>
public partial interface IPublicKeyDataDecryptorFactoryProvider {
	/// <summary>
	/// Return a <see cref="IPublicKeyDataDecryptorFactory"/> for the given secret key, or <c>null</c> if
	/// this provider cannot serve that key - for example because no matching device is present. Returning
	/// <c>null</c> lets the caller try the next registered provider, so it is the right answer for
	/// "not mine"; throw a <see cref="PgpException"/> only when the key is ours and something went
	/// wrong.
	/// </summary>
	/// <param name="secretKey">secret key the message was encrypted to</param>
	/// <param name="passphraseProvider">callback supplying the key passphrase, or a device PIN</param>
	/// <returns>a decryptor factory, or <c>null</c> if this provider cannot serve the key</returns>
	/// <exception cref="PgpException">if the key is one this provider handles but a factory cannot be built</exception>
	IPublicKeyDataDecryptorFactory ProvidePublicKeyDataDecryptorFactory(OpenPgpKey.OpenPgpSecretKey secretKey, IKeyPassphraseProvider passphraseProvider);
}

public sealed class IPublicKeyDataDecryptorFactoryProviderLambda(System.Func<OpenPgpKey.OpenPgpSecretKey, IKeyPassphraseProvider, IPublicKeyDataDecryptorFactory> body) : IPublicKeyDataDecryptorFactoryProvider {
	public IPublicKeyDataDecryptorFactory ProvidePublicKeyDataDecryptorFactory(OpenPgpKey.OpenPgpSecretKey a0, IKeyPassphraseProvider a1) {
		return body(a0, a1);
	}
}
