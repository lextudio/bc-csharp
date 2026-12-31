namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;

/// <summary>Base interface for an object that can calculate a handshake hash.</summary>
public partial interface ITlsHandshakeHash : ITlsHash {
	void CopyBufferTo(System.IO.Stream output);

	void ForceBuffering();

	void NotifyPrfDetermined();

	void TrackHashAlgorithm(int cryptoHashAlgorithm);

	void SealHashAlgorithms();

	void StopTracking();

	ITlsHash ForkPrfHash();

	byte[] GetFinalHash(int cryptoHashAlgorithm);
}
