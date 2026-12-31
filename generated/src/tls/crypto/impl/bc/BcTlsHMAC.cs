namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ITlsHmac = Org.BouncyCastle.Tls.Crypto.ITlsHmac;

internal sealed partial class BcTlsHmac : ITlsHmac {
	private readonly HMac m_hmac;

	internal BcTlsHmac(HMac hmac) {
		this.m_hmac = hmac;
	}

	public void SetKey(byte[] key, int keyOff, int keyLen) {
		m_hmac.Init(new KeyParameter(key, keyOff, keyLen));
	}

	public void Update(byte[] input, int inOff, int length) {
		m_hmac.BlockUpdate(input, inOff, length);
	}

	public byte[] CalculateMac() {
		byte[] rv = new byte[m_hmac.GetMacSize()];
		m_hmac.DoFinal(rv, 0);
		return rv;
	}

	public void CalculateMac(byte[] output, int outOff) {
		m_hmac.DoFinal(output, outOff);
	}

	public int InternalBlockSize {
		get {
			return ((IExtendedDigest)m_hmac.UnderlyingDigest).ByteLength;
		}
	}

	public int MacLength {
		get {
			return m_hmac.GetMacSize();
		}
	}

	public void Reset() {
		m_hmac.Reset();
	}
}
