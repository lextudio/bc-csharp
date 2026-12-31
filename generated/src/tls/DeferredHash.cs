namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using CryptoHashAlgorithm = Org.BouncyCastle.Tls.Crypto.CryptoHashAlgorithm;
using Integers = Org.BouncyCastle.Utilities.Integers;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;

/// <summary>Buffers input until the hash algorithm is determined.</summary>
internal partial class DeferredHash : ITlsHandshakeHash {
	protected const int BufferingHashLimit = 4;

	protected ITlsContext m_context;

	private DigestInputBuffer m_buf;

	private Hashtable<object, object> m_hashes;

	private bool m_forceBuffering;

	private bool m_sealed;

	internal DeferredHash(ITlsContext context) {
		this.m_context = context;
		this.m_buf = new DigestInputBuffer();
		this.m_hashes = new Hashtable<object, object>();
		this.m_forceBuffering = false;
		this.m_sealed = false;
	}

	public virtual void CopyBufferTo(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		if (m_buf == null) {
			// If you see this, you need to call forceBuffering() before sealHashAlgorithms()
			throw new System.InvalidOperationException("Not buffering");
		}
		m_buf.CopyInputTo(output_);
	}

	public virtual void ForceBuffering() {
		if (m_sealed) {
			throw new System.InvalidOperationException("Too late to force buffering");
		}
		this.m_forceBuffering = true;
	}

	public virtual void NotifyPrfDetermined() {
		SecurityParameters securityParameters = m_context.SecurityParametersHandshake;
		switch (securityParameters.PRFAlgorithm) {
		case PrfAlgorithm.ssl_prf_legacy:
		case PrfAlgorithm.tls_prf_legacy:
			{
				CheckTrackingHash(CryptoHashAlgorithm.md5);
				CheckTrackingHash(CryptoHashAlgorithm.sha1);
				break;
			}
		default:
			{
				CheckTrackingHash(securityParameters.PrfCryptoHashAlgorithm);
				break;
			}
		}
	}

	public virtual void TrackHashAlgorithm(int cryptoHashAlgorithm) {
		if (m_sealed) {
			throw new System.InvalidOperationException("Too late to track more hash algorithms");
		}
		CheckTrackingHash(cryptoHashAlgorithm);
	}

	public virtual void SealHashAlgorithms() {
		if (m_sealed) {
			throw new System.InvalidOperationException("Already sealed");
		}
		this.m_sealed = true;
		CheckStopBuffering();
	}

	public virtual void StopTracking() {
		SecurityParameters securityParameters = m_context.SecurityParametersHandshake;
		Hashtable<object, object> newHashes = new Hashtable<object, object>();
		switch (securityParameters.PRFAlgorithm) {
		case PrfAlgorithm.ssl_prf_legacy:
		case PrfAlgorithm.tls_prf_legacy:
			{
				CloneHash(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,global::Org.BouncyCastle.Tls.Crypto.ITlsHash>(newHashes), CryptoHashAlgorithm.md5);
				CloneHash(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,global::Org.BouncyCastle.Tls.Crypto.ITlsHash>(newHashes), CryptoHashAlgorithm.sha1);
				break;
			}
		default:
			{
				CloneHash(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,global::Org.BouncyCastle.Tls.Crypto.ITlsHash>(newHashes), securityParameters.PrfCryptoHashAlgorithm);
				break;
			}
		}
		this.m_buf = null;
		this.m_hashes = newHashes;
		this.m_forceBuffering = false;
		this.m_sealed = true;
	}

	public virtual ITlsHash ForkPrfHash() {
		CheckStopBuffering();
		SecurityParameters securityParameters = m_context.SecurityParametersHandshake;
		ITlsHash prfHash;
		switch (securityParameters.PRFAlgorithm) {
		case PrfAlgorithm.ssl_prf_legacy:
		case PrfAlgorithm.tls_prf_legacy:
			{
				ITlsHash md5Hash = CloneHash(CryptoHashAlgorithm.md5);
				ITlsHash sha1Hash = CloneHash(CryptoHashAlgorithm.sha1);
				prfHash = new CombinedHash(m_context, md5Hash, sha1Hash);
				break;
			}
		default:
			{
				prfHash = CloneHash(securityParameters.PrfCryptoHashAlgorithm);
				break;
			}
		}
		if (m_buf != null) {
			m_buf.UpdateDigest(prfHash);
		}
		return prfHash;
	}

	public virtual byte[] GetFinalHash(int cryptoHashAlgorithm) {
		ITlsHash hash = (ITlsHash)m_hashes.Get(Box(cryptoHashAlgorithm));
		if (hash == null) {
			throw new System.InvalidOperationException("CryptoHashAlgorithm." + cryptoHashAlgorithm + " is not being tracked");
		}
		CheckStopBuffering();
		hash = hash.CloneHash();
		if (m_buf != null) {
			m_buf.UpdateDigest(hash);
		}
		return hash.CalculateHash();
	}

	public virtual void Update(byte[] input, int inOff, int len) {
		if (m_buf != null) {
			m_buf.Write(input, inOff, len);
			return;
		}
		Enumeration<object> e = m_hashes.Elements();
		while (e.HasMoreElements()) {
			ITlsHash hash = (ITlsHash)e.NextElement();
			hash.Update(input, inOff, len);
		}
	}

	public virtual byte[] CalculateHash() {
		throw new System.InvalidOperationException("Use 'forkPRFHash' to get a definite hash");
	}

	public virtual ITlsHash CloneHash() {
		throw new System.InvalidOperationException("attempt to clone a DeferredHash");
	}

	public virtual void Reset() {
		if (m_buf != null) {
			m_buf.Reset();
			return;
		}
		Enumeration<object> e = m_hashes.Elements();
		while (e.HasMoreElements()) {
			ITlsHash hash = (ITlsHash)e.NextElement();
			hash.Reset();
		}
	}

	protected virtual int? Box(int cryptoHashAlgorithm) {
		return Integers.ValueOf(cryptoHashAlgorithm);
	}

	protected virtual void CheckStopBuffering() {
		if (!m_forceBuffering && m_sealed && m_buf != null && m_hashes.Size() <= BufferingHashLimit) {
			Enumeration<object> e = m_hashes.Elements();
			while (e.HasMoreElements()) {
				ITlsHash hash = (ITlsHash)e.NextElement();
				m_buf.UpdateDigest(hash);
			}
			this.m_buf = null;
		}
	}

	protected virtual void CheckTrackingHash(int cryptoHashAlgorithm) {
		CheckTrackingHash(Box(cryptoHashAlgorithm));
	}

	protected virtual void CheckTrackingHash(int? cryptoHashAlgorithm) {
		if (!m_hashes.ContainsKey(cryptoHashAlgorithm)) {
			ITlsHash hash = m_context.Crypto.CreateHash(cryptoHashAlgorithm.IntValue());
			m_hashes.Put(cryptoHashAlgorithm, hash);
		}
	}

	protected virtual ITlsHash CloneHash(int cryptoHashAlgorithm) {
		return CloneHash(Box(cryptoHashAlgorithm));
	}

	protected virtual ITlsHash CloneHash(int? cryptoHashAlgorithm) {
		return ((ITlsHash)m_hashes.Get(cryptoHashAlgorithm)).CloneHash();
	}

	protected virtual void CloneHash(System.Collections.Generic.IDictionary<System.Int32,global::Org.BouncyCastle.Tls.Crypto.ITlsHash> newHashes, int cryptoHashAlgorithm) {
		Hashtable<object, object> newHashes_ = Org.BouncyCastle.Sharpen.NetCollections.From(newHashes, (Hashtable<object, object>)null);
		CloneHash(newHashes_, Box(cryptoHashAlgorithm));
	}

	protected virtual void CloneHash(Hashtable<object, object> newHashes, int? cryptoHashAlgorithm) {
		ITlsHash hash = CloneHash(cryptoHashAlgorithm);
		if (m_buf != null) {
			m_buf.UpdateDigest(hash);
		}
		newHashes.Put(cryptoHashAlgorithm, hash);
	}
}
