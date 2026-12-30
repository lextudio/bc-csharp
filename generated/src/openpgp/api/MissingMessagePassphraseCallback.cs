namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;

public partial interface IMissingMessagePassphraseCallback {
	/*
	 * Return a passphrase for message decryption.
	 * Returning null means, that no passphrase is available and decryption is aborted.
	 *
	 * @return passphrase
	 */
	char[] GetMessagePassphrase();
}

public sealed class IMissingMessagePassphraseCallbackLambda(System.Func<char[]> body) : IMissingMessagePassphraseCallback {
	public char[] GetMessagePassphrase() {
		return body();
	}
}
