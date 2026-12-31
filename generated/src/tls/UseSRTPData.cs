namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>RFC 5764 4.1.1</summary>
public partial class UseSrtpData {
	protected int[] protectionProfiles;

	protected byte[] mki;

	/// <param name="protectionProfiles">see <see cref="SrtpProtectionProfile"/> for valid constants.</param>
	/// <param name="mki">valid lengths from 0 to 255.</param>
	public UseSrtpData(int[] protectionProfiles, byte[] mki) {
		if (TlsUtilities.IsNullOrEmpty(protectionProfiles) || protectionProfiles.Length >= (1 << 15)) {
			throw new System.ArgumentException("'protectionProfiles' must have length from 1 to (2^15 - 1)");
		}
		if (mki == null) {
			mki = TlsUtilities.EmptyBytes;
		}
		else if (mki.Length > 255) {
			throw new System.ArgumentException("'mki' cannot be longer than 255 bytes");
		}
		this.protectionProfiles = protectionProfiles;
		this.mki = mki;
	}

	/// <returns>see <see cref="SrtpProtectionProfile"/> for valid constants.</returns>
	public virtual int[] ProtectionProfiles {
		get {
			return protectionProfiles;
		}
	}

	/// <returns>valid lengths from 0 to 255.</returns>
	public virtual byte[] Mki {
		get {
			return mki;
		}
	}
}
