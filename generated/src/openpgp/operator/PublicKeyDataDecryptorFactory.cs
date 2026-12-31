namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using PublicKeyEncSessionPacket = Org.BouncyCastle.Bcpg.PublicKeyEncSessionPacket;

/// <summary>
/// Factory for public-key based <see cref="IPgpDataDecryptor">PGPDataDecryptors</see>.
/// The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
/// implementation to use to decrypt OpenPGP messages that were encrypted to a public-key.
/// </summary>
public partial interface IPublicKeyDataDecryptorFactory : IPgpDataDecryptorFactory {
	/// <summary>
	/// Recover the plain session info by decrypting the encrypted session key.
	/// The session info ALWAYS has the symmetric algorithm ID prefixed, so the return value is:
	/// </summary>
	/// <param name="pkesk">public-key encrypted session-key packet</param>
	/// <param name="encData">encrypted data (sed/seipd/oed) packet</param>
	/// <returns>decrypted session info</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks><code>[sym-alg][session-key][checksum]?</code></remarks>
	byte[] RecoverSessionData(PublicKeyEncSessionPacket pkesk, InputStreamPacket encData);

	/// <summary>
	/// Recover the plain session info by decrypting the encrypted session key.
	/// This method returns the decrypted session info as-is (without prefixing missing cipher algorithm),
	/// so the return value is:
	/// </summary>
	/// <param name="keyAlgorithm">public key algorithm</param>
	/// <param name="secKeyData">encrypted session key data</param>
	/// <returns>decrypted session info</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks>
	/// <code>[sym-alg]?[session-key][checksum]?</code><para>Deprecated. use <see cref="IPublicKeyDataDecryptorFactory.RecoverSessionData"/> instead.</para>
	/// </remarks>
	byte[] RecoverSessionData(int keyAlgorithm, byte[][] secKeyData);

	/// <summary>
	/// Recover the plain session info by decrypting the encrypted session key.
	/// This method returns the decrypted session info as-is (without prefixing missing cipher algorithm),
	/// so the return value is:
	/// </summary>
	/// <param name="keyAlgorithm">public key algorithm</param>
	/// <param name="secKeyData">encrypted session key data</param>
	/// <param name="pkeskVersion">version of the PKESK packet</param>
	/// <returns>decrypted session info</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks>
	/// <code>[sym-alg]?[session-key][checksum]?</code><para>Deprecated. use <see cref="IPublicKeyDataDecryptorFactory.RecoverSessionData"/> instead.</para>
	/// </remarks>
	byte[] RecoverSessionData(int keyAlgorithm, byte[][] secKeyData, int pkeskVersion);
}
