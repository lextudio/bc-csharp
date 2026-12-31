namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoHashAlgorithm = Org.BouncyCastle.Tls.Crypto.CryptoHashAlgorithm;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;

/// <summary>A combined hash, which implements md5(m) || sha1(m).</summary>
public partial class CombinedHash : ITlsHash {
	protected ITlsContext m_context;

	protected ITlsCrypto m_crypto;

	protected ITlsHash m_md5;

	protected ITlsHash m_sha1;

	internal CombinedHash(ITlsContext context, ITlsHash md5, ITlsHash sha1) {
		this.m_context = context;
		this.m_crypto = context.Crypto;
		this.m_md5 = md5;
		this.m_sha1 = sha1;
	}

	public CombinedHash(ITlsCrypto crypto) {
		this.m_crypto = crypto;
		this.m_md5 = crypto.CreateHash(CryptoHashAlgorithm.md5);
		this.m_sha1 = crypto.CreateHash(CryptoHashAlgorithm.sha1);
	}

	public CombinedHash(CombinedHash t) {
		this.m_context = t.m_context;
		this.m_crypto = t.m_crypto;
		this.m_md5 = t.m_md5.CloneHash();
		this.m_sha1 = t.m_sha1.CloneHash();
	}

	public virtual void Update(byte[] input, int inOff, int len) {
		m_md5.Update(input, inOff, len);
		m_sha1.Update(input, inOff, len);
	}

	public virtual byte[] CalculateHash() {
		if (null != m_context && TlsUtilities.IsSsl(m_context)) {
			Ssl3Utilities.CompleteCombinedHash(m_context, m_md5, m_sha1);
		}
		return Arrays.Concatenate(m_md5.CalculateHash(), m_sha1.CalculateHash());
	}

	public virtual ITlsHash CloneHash() {
		return new CombinedHash(this);
	}

	public virtual void Reset() {
		m_md5.Reset();
		m_sha1.Reset();
	}
}
