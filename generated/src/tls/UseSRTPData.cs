namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * RFC 5764 4.1.1
 */
public partial class UseSrtpData {
	protected int[] protectionProfiles;

	protected byte[] mki;

	/*
	 * @param protectionProfiles see {@link SRTPProtectionProfile} for valid constants.
	 * @param mki                valid lengths from 0 to 255.
	 */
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

	/*
	 * @return see {@link SRTPProtectionProfile} for valid constants.
	 */
	public virtual int[] ProtectionProfiles {
		get {
			return protectionProfiles;
		}
	}

	/*
	 * @return valid lengths from 0 to 255.
	 */
	public virtual byte[] Mki {
		get {
			return mki;
		}
	}
}
