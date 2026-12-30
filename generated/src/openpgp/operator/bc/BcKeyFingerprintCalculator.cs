namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using MD5Digest = Org.BouncyCastle.Crypto.Digests.MD5Digest;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using RsaPublicBcpgKey = Org.BouncyCastle.Bcpg.RsaPublicBcpgKey;
using Sha1Digest = Org.BouncyCastle.Crypto.Digests.Sha1Digest;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

public partial class BcKeyFingerprintCalculator : IKeyFingerPrintCalculator {
	public virtual byte[] CalculateFingerprint(PublicKeyPacket publicPk) {
		IBcpgKey key = publicPk.Key;
		IDigest digest;
		if (publicPk.Version <= PublicKeyPacket.Version3) {
			if (!(key is RsaPublicBcpgKey)) {
				throw new PgpException("Version 3 OpenPGP keys can only use RSA. Found " + key.GetType().GetName());
			}
			RsaPublicBcpgKey rK = (RsaPublicBcpgKey)key;
			try {
				digest = new MD5Digest();
				byte[] bytes = (new MPInteger(rK.Modulus)).GetEncoded();
				digest.BlockUpdate(bytes, 2, bytes.Length - 2);
				bytes = (new MPInteger(rK.PublicExponent)).GetEncoded();
				digest.BlockUpdate(bytes, 2, bytes.Length - 2);
			}
			catch (System.IO.IOException e) {
				throw new PgpException("can't encode key components: " + e.Message, e);
			}
		}
		else if (publicPk.Version == PublicKeyPacket.Version4) {
			try {
				byte[] kBytes = publicPk.GetEncodedContents();
				digest = new Sha1Digest();
				digest.Update(unchecked((byte)(0x99)));
				digest.Update((byte)(kBytes.Length >> 8));
				digest.Update((byte)kBytes.Length);
				digest.BlockUpdate(kBytes, 0, kBytes.Length);
			}
			catch (System.IO.IOException e) {
				throw new PgpException("can't encode key components: " + e.Message, e);
			}
		}
		else if (publicPk.Version == PublicKeyPacket.LibrePgp5 || publicPk.Version == PublicKeyPacket.Version6) {
			try {
				byte[] kBytes = publicPk.GetEncodedContents();
				digest = new Sha256Digest();
				digest.Update((byte)(publicPk.Version == PublicKeyPacket.Version6 ? 0x9b : 0x9a));
				digest.Update((byte)(kBytes.Length >> 24));
				digest.Update((byte)(kBytes.Length >> 16));
				digest.Update((byte)(kBytes.Length >> 8));
				digest.Update((byte)kBytes.Length);
				digest.BlockUpdate(kBytes, 0, kBytes.Length);
			}
			catch (System.IO.IOException e) {
				throw new PgpException("can't encode key components: " + e.Message, e);
			}
		}
		else {
			throw new UnsupportedPacketVersionException("Unsupported PGP key version: " + publicPk.Version);
		}
		byte[] digBuf = new byte[digest.GetDigestSize()];
		digest.DoFinal(digBuf, 0);
		return digBuf;
	}
}
