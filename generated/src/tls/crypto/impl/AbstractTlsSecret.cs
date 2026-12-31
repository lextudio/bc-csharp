namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ITlsEncryptor = Org.BouncyCastle.Tls.Crypto.ITlsEncryptor;
using ITlsHmac = Org.BouncyCastle.Tls.Crypto.ITlsHmac;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>Base class for a TlsSecret implementation which captures common code and fields.</summary>
public abstract partial class AbstractTlsSecret : ITlsSecret {
	protected static byte[] CopyData(AbstractTlsSecret other) {
		return other.CopyData();
	}

	protected byte[] m_data;

	/// <summary>Base constructor.</summary>
	/// <param name="data">the byte[] making up the secret value.</param>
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
			ITlsHmac hmac = Crypto.CreateHmacForHash(cryptoHashAlgorithm);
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

	public virtual byte[] Encrypt(ITlsEncryptor encryptor) {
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

	public virtual bool IsAlive {
		get {
			lock (this) {
				return null != m_data;
			}
		}
	}

	internal virtual byte[] CopyData() {
		lock (this) {
			return Arrays.Clone(m_data);
		}
	}

	public abstract ITlsSecret DeriveUsingPrf(int a0, string a1, byte[] a2, int a3);

	public abstract ITlsSecret HkdfExpand(int a0, byte[] a1, int a2);

	public abstract ITlsSecret HkdfExtract(int a0, ITlsSecret a1);
}
