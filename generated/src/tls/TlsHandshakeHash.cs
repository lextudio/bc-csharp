namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsHash = Org.BouncyCastle.Tls.Crypto.TlsHash;

/*
 * Base interface for an object that can calculate a handshake hash.
 */
public partial interface TlsHandshakeHash : TlsHash {
	void CopyBufferTo(System.IO.Stream output);

	void ForceBuffering();

	void NotifyPrfDetermined();

	void TrackHashAlgorithm(int cryptoHashAlgorithm);

	void SealHashAlgorithms();

	void StopTracking();

	TlsHash ForkPrfHash();

	byte[] GetFinalHash(int cryptoHashAlgorithm);
}
