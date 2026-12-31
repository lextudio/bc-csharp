namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Integers = Org.BouncyCastle.Utilities.Integers;

/// <summary>RFC 5764 DTLS Extension to Establish Keys for SRTP.</summary>
public partial class TlsSrtpUtilities {
	public static readonly int? EXT_use_srtp = Integers.ValueOf(ExtensionType.use_srtp);

	public static void AddUseSrtpExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions, UseSrtpData useSRTPData) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		extensions_.Put(EXT_use_srtp, CreateUseSrtpExtension(useSRTPData));
	}

	public static UseSrtpData GetUseSrtpExtension(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> extensions) {
		Hashtable<object, object> extensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(extensions, (Hashtable<object, object>)null);
		byte[] extensionData = TlsUtilities.GetExtensionData(extensions_, EXT_use_srtp);
		return extensionData == null ? null : ReadUseSrtpExtension(extensionData);
	}

	public static byte[] CreateUseSrtpExtension(UseSrtpData useSRTPData) {
		if (useSRTPData == null) {
			throw new System.ArgumentException("'useSRTPData' cannot be null");
		}
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		// SRTPProtectionProfiles
		TlsUtilities.WriteUint16ArrayWithUint16Length(useSRTPData.ProtectionProfiles, buf);
		// srtp_mki
		TlsUtilities.WriteOpaque8(useSRTPData.Mki, buf);
		return buf.ToByteArray();
	}

	public static UseSrtpData ReadUseSrtpExtension(byte[] extensionData) {
		if (extensionData == null) {
			throw new System.ArgumentException("'extensionData' cannot be null");
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(extensionData);
		// SRTPProtectionProfiles
		int length = TlsUtilities.ReadUint16(buf);
		if (length < 2 || (length & 1) != 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int[] protectionProfiles = TlsUtilities.ReadUint16Array(length / 2, buf);
		// srtp_mki
		byte[] mki = TlsUtilities.ReadOpaque8(buf);
		TlsProtocol.AssertEmpty(buf);
		return new UseSrtpData(protectionProfiles, mki);
	}
}
