using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Gnu;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Bcpg.Sig;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpPublicKey
    {
        /// <summary>Calculate the fingerprint of a public key packet.</summary>
        /// <param name="publicPk">The packet.</param>
        /// <returns>The fingerprint.</returns>
        public static byte[] CalculateFingerprint(PublicKeyPacket publicPk)
        {
            IBcpgKey key = publicPk.Key;
            IDigest digest;

            if (publicPk.Version <= PublicKeyPacket.Version3)
            {
                if (!(key is RsaPublicBcpgKey rK))
                    throw new PgpException("Version 3 OpenPGP keys can only use RSA. Found " + Platform.GetTypeName(key));

                try
                {
                    digest = PgpUtilities.CreateDigest(HashAlgorithmTag.MD5);

                    UpdateDigest(digest, rK.Modulus);
                    UpdateDigest(digest, rK.PublicExponent);
                }
                catch (Exception e)
                {
                    throw new PgpException("can't encode key components: " + e.Message, e);
                }
            }
            else if (publicPk.Version == PublicKeyPacket.Version4)
            {
                try
                {
                    byte[] kBytes = publicPk.GetEncodedContents();

                    digest = PgpUtilities.CreateDigest(HashAlgorithmTag.Sha1);

                    digest.Update(0x99);
                    digest.Update((byte)(kBytes.Length >> 8));
                    digest.Update((byte)kBytes.Length);
                    digest.BlockUpdate(kBytes, 0, kBytes.Length);
                }
                catch (Exception e)
                {
                    throw new PgpException("can't encode key components: " + e.Message, e);
                }
            }
            else if (publicPk.Version == PublicKeyPacket.LibrePgp5 || publicPk.Version == PublicKeyPacket.Version6)
            {
                try
                {
                    byte[] kBytes = publicPk.GetEncodedContents();

                    digest = PgpUtilities.CreateDigest(HashAlgorithmTag.Sha256);

                    digest.Update((byte)(publicPk.Version == PublicKeyPacket.Version6 ? 0x9B : 0x9A));

                    digest.Update((byte)(kBytes.Length >> 24));
                    digest.Update((byte)(kBytes.Length >> 16));
                    digest.Update((byte)(kBytes.Length >> 8));
                    digest.Update((byte)kBytes.Length);
                    digest.BlockUpdate(kBytes, 0, kBytes.Length);
                }
                catch (Exception e)
                {
                    throw new PgpException("can't encode key components: " + e.Message, e);
                }
            }
            else
            {
                throw new UnsupportedPacketVersionException("Unsupported PGP key version: " + publicPk.Version);
            }

            return DigestUtilities.DoFinal(digest);
        }

        private static void UpdateDigest(IDigest d, BigInteger b)
        {
            byte[] bytes = b.ToByteArrayUnsigned();
            d.BlockUpdate(bytes, 0, bytes.Length);
        }

        private static readonly int[] MasterKeyCertificationTypes = new int[]
        {
            PgpSignature.PositiveCertification,
            PgpSignature.CasualCertification,
            PgpSignature.NoCertification,
            PgpSignature.DefaultCertification,
            PgpSignature.DirectKey,
        };

        /// <summary>
        /// The number of valid seconds from creation time - zero means no expiry - deriving a subkey's
        /// expiry only from binding signatures that cryptographically verify against
        /// <paramref name="masterKey"/>.
        /// </summary>
        /// <remarks>
        /// Prefer this overload over <see cref="GetValidSeconds()"/> when the expiry of a subkey is used
        /// for a security decision: any binding signature packet that does not verify against the primary
        /// key is ignored, so an appended forged binding packet cannot influence the reported expiry.
        /// For a (v4+) master key the expiry still comes from its own self-signatures and
        /// <paramref name="masterKey"/> is not consulted.
        /// </remarks>
        /// <param name="masterKey">The primary key that binds this key; required when this is a subkey.</param>
        /// <exception cref="ArgumentNullException">If this is a subkey and <paramref name="masterKey"/> is null.
        /// </exception>
        public long GetValidSeconds(PgpPublicKey masterKey)
        {
            if (publicPk.Version <= 3)
                return (long)publicPk.ValidDays * (24 * 60 * 60);

            if (IsMasterKey)
            {
                // A master key's expiry comes from its own self-signatures (see GetValidSeconds()).
                for (int i = 0; i != MasterKeyCertificationTypes.Length; i++)
                {
                    long seconds = GetExpirationTimeFromSig(true, MasterKeyCertificationTypes[i]);
                    if (seconds >= 0)
                        return seconds;
                }

                return 0;
            }

            if (masterKey == null)
                throw new ArgumentNullException(nameof(masterKey));

            // Only subkey binding signatures that verify against the master key are trusted. The DirectKey
            // fallback used by GetValidSeconds() is intentionally omitted here: it is not the common path
            // and a DirectKey signature is not verifiable via VerifyCertification(masterKey, subKey).
            long bindingSeconds = GetVerifiedBindingExpirationTime(masterKey);
            if (bindingSeconds >= 0)
                return bindingSeconds;

            return 0;
        }

        private long GetVerifiedBindingExpirationTime(PgpPublicKey masterKey)
        {
            long expiryTime = -1L;
            long lastDate = -1L;

            foreach (PgpSignature sig in GetSignaturesOfType(PgpSignature.SubkeyBinding))
            {
                /*
                 * Trust only binding signatures that cryptographically verify against the master key. The
                 * signature's claimed issuer Key ID is not relied on (verification uses masterKey), so a
                 * forged packet cannot slip through by advertising any particular issuer.
                 */
                if (!VerifyBindingSignature(sig, masterKey))
                    continue;

                /*
                 * RFC 4880 5.2.4.1: the most recent binding signature wins, even if it omits the Key
                 * Expiration Time subpacket (which removes any previously asserted expiry).
                 */
                long thisDate = sig.CreationTime.Ticks;
                if (thisDate > lastDate)
                {
                    lastDate = thisDate;

                    PgpSignatureSubpacketVector hashed = sig.GetHashedSubPackets();
                    expiryTime = hashed == null ? 0L : hashed.GetKeyExpirationTime();
                }
            }

            return expiryTime;
        }

        private bool VerifyBindingSignature(PgpSignature sig, PgpPublicKey masterKey)
        {
            try
            {
                sig.InitVerify(masterKey);

                return sig.VerifyCertification(masterKey, this);
            }
            catch (Exception)
            {
                // Any failure (malformed packet, unsupported/invalid signature, key mismatch) is treated
                // as "not verified" so a forged binding packet cannot influence the computed expiry.
                return false;
            }
        }

        /// <exception cref="PgpException"/>
        private static void JoinPgpSignatureList(IList<PgpSignature> source, IList<PgpSignature> rlt, bool needBreak,
            bool isNotNull)
        {
            if (!isNotNull)
                return;

            // rlt is indexed once rather than scanned for each signature of source, which was quadratic - see PGPSignature.Identity
            var indices = new Dictionary<PgpSignature.Identity, int>();
            for (int i = 0; i < rlt.Count; i++)
            {
                var identity = new PgpSignature.Identity(rlt[i]);
                CollectionUtilities.TryAdd(indices, identity, i);
            }

            foreach (PgpSignature copySubSig in source)
            {
                var identity = new PgpSignature.Identity(copySubSig);
                if (indices.TryGetValue(identity, out int i))
                {
                    rlt[i] = PgpSignature.Join(rlt[i], copySubSig);

                    if (needBreak)
                        break;
                }
                else
                {
                    indices.Add(identity, rlt.Count);
                    rlt.Add(copySubSig);
                }
            }
        }
    }
}
