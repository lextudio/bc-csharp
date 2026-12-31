namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;

internal sealed partial class BcTlsHash : ITlsHash {
	private readonly BcTlsCrypto m_crypto;

	private readonly int m_cryptoHashAlgorithm;

	private readonly IDigest m_digest;

	internal BcTlsHash(BcTlsCrypto crypto, int cryptoHashAlgorithm) : this(crypto, cryptoHashAlgorithm, crypto.CreateDigest(cryptoHashAlgorithm)) {
	}

	private BcTlsHash(BcTlsCrypto crypto, int cryptoHashAlgorithm, IDigest digest) {
		this.m_crypto = crypto;
		this.m_cryptoHashAlgorithm = cryptoHashAlgorithm;
		this.m_digest = digest;
	}

	public void Update(byte[] data, int offSet, int length) {
		m_digest.BlockUpdate(data, offSet, length);
	}

	public byte[] CalculateHash() {
		byte[] rv = new byte[m_digest.GetDigestSize()];
		m_digest.DoFinal(rv, 0);
		return rv;
	}

	public ITlsHash CloneHash() {
		return new BcTlsHash(m_crypto, m_cryptoHashAlgorithm, m_crypto.CloneDigest(m_cryptoHashAlgorithm, m_digest));
	}

	public void Reset() {
		m_digest.Reset();
	}
}
