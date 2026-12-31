namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

internal partial class Ssl3Utilities {
	private static readonly byte[] SSL_CLIENT = new byte[] { 0x43, 0x4C, 0x4E, 0x54 };

	private static readonly byte[] SSL_SERVER = new byte[] { 0x53, 0x52, 0x56, 0x52 };

	private const byte IPAD_BYTE = unchecked((byte)(0x36));

	private const byte OPAD_BYTE = unchecked((byte)(0x5C));

	private static readonly byte[] IPAD = GenPad(IPAD_BYTE, 48);

	private static readonly byte[] OPAD = GenPad(OPAD_BYTE, 48);

	internal static byte[] CalculateVerifyData(ITlsHandshakeHash handshakeHash, bool isServer) {
		ITlsHash prf = handshakeHash.ForkPrfHash();
		byte[] sslSender = isServer ? SSL_SERVER : SSL_CLIENT;
		prf.Update(sslSender, 0, sslSender.Length);
		return prf.CalculateHash();
	}

	internal static void CompleteCombinedHash(ITlsContext context, ITlsHash md5, ITlsHash sha1) {
		ITlsSecret masterSecret = context.SecurityParametersHandshake.MasterSecret;
		byte[] master_secret = context.Crypto.AdoptSecret(masterSecret).Extract();
		CompleteHash(master_secret, md5, 48);
		CompleteHash(master_secret, sha1, 40);
	}

	private static void CompleteHash(byte[] master_secret, ITlsHash hash, int padLength) {
		hash.Update(master_secret, 0, master_secret.Length);
		hash.Update(IPAD, 0, padLength);
		byte[] tmp = hash.CalculateHash();
		hash.Update(master_secret, 0, master_secret.Length);
		hash.Update(OPAD, 0, padLength);
		hash.Update(tmp, 0, tmp.Length);
	}

	private static byte[] GenPad(byte b, int count) {
		byte[] padding = new byte[count];
		Arrays.Fill(padding, b);
		return padding;
	}

	internal static byte[] ReadEncryptedPms(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		return Streams.ReadAll(input_);
	}

	internal static void WriteEncryptedPms(byte[] encryptedPMS, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write(encryptedPMS);
	}
}
