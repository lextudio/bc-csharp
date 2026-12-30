using System;
using System.IO;

using Org.BouncyCastle.Utilities.Date;

namespace Org.BouncyCastle.Bcpg
{
    partial class PublicKeyPacket
    {
        /// <summary>The maximum length of a public key packet body that is accepted.</summary>
        public static readonly int MaxLength = 2 * 1024 * 1024; // 2MiB; e.g. McEliece keys can get ~1MiB in size

        /**
         * Parse algorithm-specific public key material.
         * @param in input stream which read just up to the public key material
         * @param algorithmId public key algorithm ID
         * @param optLen optional: Length of the public key material. -1 if not present.
         * @throws IOException if the pk material cannot be parsed
         */
        private IBcpgKey ParseKey(BcpgInputStream bcpgIn, PublicKeyAlgorithmTag algorithm, long optLen)
        {
            try
            {
                switch (algorithm)
                {
                case PublicKeyAlgorithmTag.RsaEncrypt:
                case PublicKeyAlgorithmTag.RsaGeneral:
                case PublicKeyAlgorithmTag.RsaSign:
                    return new RsaPublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.Dsa:
                    return new DsaPublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.ElGamalEncrypt:
                case PublicKeyAlgorithmTag.ElGamalGeneral:
                    return new ElGamalPublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.ECDH:
                    return new ECDHPublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.X25519:
                    return new X25519PublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.X448:
                    return new X448PublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.ECDsa:
                    return new ECDsaPublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.EdDsa_Legacy:
                    return new EdDsaPublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.Ed25519:
                    return new Ed25519PublicBcpgKey(bcpgIn);
                case PublicKeyAlgorithmTag.Ed448:
                    return new Ed448PublicBcpgKey(bcpgIn);
                default:
                    if (version == LibrePgp5 || version == Version6)
                    {
                        // with version 5 & 6, we can gracefully handle unknown key types, as the length is known.
                        return new UnknownBcpgKey((int)optLen, bcpgIn);
                    }
                    throw new IOException("Unknown PGP public key algorithm encountered: " + algorithm);
                }
            }
            catch (IOException)
            {
                throw;
            }
            catch (Exception e)
            {
                throw new MalformedPacketException("Malformed PGP key.", e);
            }
        }
    }
}
