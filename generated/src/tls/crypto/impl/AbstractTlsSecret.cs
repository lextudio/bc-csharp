namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using TlsEncryptor = Org.BouncyCastle.Tls.Crypto.TlsEncryptor;
using TlsHmac = Org.BouncyCastle.Tls.Crypto.TlsHmac;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

/*
 * Base class for a TlsSecret implementation which captures common code and fields.
 */
public abstract partial class AbstractTlsSecret : TlsSecret {
	protected static byte[] CopyData(AbstractTlsSecret other) {
		return other.CopyData();
	}

	protected byte[] m_data;

	/*
	 * Base constructor.
	 *
	 * @param data the byte[] making up the secret value.
	 */
	protected AbstractTlsSecret(byte[] data) {
		this.m_data = data;
	}

	protected virtual void CheckAlive() {
		if (m_data == null) {
			throw new System.InvalidOperationException("Secret has already been extracted or destroyed");
		}
	}

	protected abstract AbstractTlsCrypto Crypto { get; }

	public virtual byte[] CalculateHmac(int cryptoHashAlgorithm, byte[] buf, int off, int len) {
		lock (this) {
			CheckAlive();
			TlsHmac hmac = Crypto.CreateHmacForHash(cryptoHashAlgorithm);
			hmac.SetKey(m_data, 0, m_data.Length);
			hmac.Update(buf, off, len);
			return hmac.CalculateMac();
		}
	}

	public virtual void Destroy() {
		lock (this) {
			if (m_data != null) {
				// TODO Is there a way to ensure the data is really overwritten?
				Arrays.Fill(m_data, unchecked((byte)(0)));
				this.m_data = null;
			}
		}
	}

	public virtual byte[] Encrypt(TlsEncryptor encryptor) {
		lock (this) {
			CheckAlive();
			return encryptor.Encrypt(m_data, 0, m_data.Length);
		}
	}

	public virtual byte[] Extract() {
		lock (this) {
			CheckAlive();
			byte[] result = m_data;
			this.m_data = null;
			return result;
		}
	}

	public virtual bool IsAlive() {
		lock (this) {
			return null != m_data;
		}
	}

	internal virtual byte[] CopyData() {
		lock (this) {
			return Arrays.Clone(m_data);
		}
	}

	public abstract TlsSecret DeriveUsingPrf(int a0, string a1, byte[] a2, int a3);

	public abstract TlsSecret HkdfExpand(int a0, byte[] a1, int a2);

	public abstract TlsSecret HkdfExtract(int a0, TlsSecret a1);
}
