namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Factory for <see cref="IPgpDataDecryptor"/> objects that use a <see cref="PgpSessionKey"/> to decrypt the content of an
/// OpenPGP message.
/// The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
/// implementation to use for message decryption.
/// </summary>
public partial interface ISessionKeyDataDecryptorFactory : IPgpDataDecryptorFactory {
	PgpSessionKey SessionKey { get; }
}
