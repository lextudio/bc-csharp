namespace Org.BouncyCastle.Gpg.Keybox.Bc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IBlobVerifier = Org.BouncyCastle.Gpg.Keybox.IBlobVerifier;
using MD5Digest = Org.BouncyCastle.Crypto.Digests.MD5Digest;
using Sha1Digest = Org.BouncyCastle.Crypto.Digests.Sha1Digest;

public partial class BcBlobVerifier : IBlobVerifier {
	private readonly Sha1Digest sha1Digest = new Sha1Digest();

	private readonly MD5Digest md5Digest = new MD5Digest();

	public virtual bool IsMatched(byte[] blobData, byte[] blobDigest) {
		sha1Digest.BlockUpdate(blobData, 0, blobData.Length);
		byte[] calculatedDigest = new byte[sha1Digest.GetDigestSize()];
		sha1Digest.DoFinal(calculatedDigest, 0);
		if (!Arrays.ConstantTimeAreEqual(calculatedDigest, blobDigest)) {
			//
			// Special case for old key boxes that used MD5.
			//
			/*
			https://git.gnupg.org/cgi-bin/gitweb.cgi?p=gnupg.git;a=blob;f=kbx/keybox-blob.c;hb=HEAD#l129
			SHA-1 checksum (useful for KS syncronisation?)
			Note, that KBX versions before GnuPG 2.1 used an MD5
			checksum.  However it was only created but never checked.
			Thus we do not expect problems if we switch to SHA-1.  If
			the checksum fails and the first 4 bytes are zero, we can
			try again with MD5.  SHA-1 has the advantage that it is
			faster on CPUs with dedicated SHA-1 support.
			 */
			if (blobDigest[0] == 0 && blobDigest[1] == 0 && blobDigest[2] == 0 && blobDigest[3] == 0) {
				md5Digest.BlockUpdate(blobData, 0, blobData.Length);
				Arrays.Fill(calculatedDigest, unchecked((byte)(0)));
				md5Digest.DoFinal(calculatedDigest, 4);
				return Arrays.ConstantTimeAreEqual(calculatedDigest, blobDigest);
			}
			return false;
		}
		return true;
	}
}
