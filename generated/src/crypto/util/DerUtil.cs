namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

internal partial class DerUtilities {
	internal static Asn1OctetString GetOctetString(byte[] data) {
		if (data == null) {
			return new DerOctetString(new byte[0]);
		}
		return new DerOctetString(Arrays.Clone(data));
	}

	internal static byte[] ToByteArray(Asn1Object primitive) {
		try {
			return primitive.GetEncoded();
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("Cannot get encoding: " + e.Message, e);
		}
	}
}
