using System;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cryptlib;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Gnu;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpKeyConverter
    {
        private static readonly PgpKdfParameters DefaultKdfParameters128 = new PgpKdfParameters(HashAlgorithmTag.Sha256,
            SymmetricKeyAlgorithmTag.Aes128);
        private static readonly PgpKdfParameters DefaultKdfParameters192 = new PgpKdfParameters(HashAlgorithmTag.Sha384,
            SymmetricKeyAlgorithmTag.Aes192);
        private static readonly PgpKdfParameters DefaultKdfParameters256 = new PgpKdfParameters(HashAlgorithmTag.Sha512,
            SymmetricKeyAlgorithmTag.Aes256);

        internal static AsymmetricKeyParameter GetPublicKey(PgpPublicKey pubKey) =>
            GetPublicKey(pubKey.PublicKeyPacket);

        internal static AsymmetricKeyParameter GetPublicKey(PublicKeyPacket publicKeyPacket)
        {
            try
            {
                var pubKey = publicKeyPacket.Key;

                switch (publicKeyPacket.Algorithm)
                {
                case PublicKeyAlgorithmTag.Dsa:
                {
                    DsaPublicBcpgKey dsaK = (DsaPublicBcpgKey)pubKey;
                    return new DsaPublicKeyParameters(dsaK.Y, new DsaParameters(dsaK.P, dsaK.Q, dsaK.G));
                }
                case PublicKeyAlgorithmTag.ECDH:
                {
                    ECDHPublicBcpgKey ecdhK = (ECDHPublicBcpgKey)pubKey;
                    var curveOid = ecdhK.CurveOid;

                    // Legacy X25519
                    if (PgpUtilities.IsX25519(curveOid))
                    {
                        byte[] pEnc = BigIntegers.AsUnsignedByteArray(1 + X25519.PointSize, ecdhK.EncodedPoint);
                        if (pEnc[0] != 0x40)
                            throw new ArgumentException("Invalid X25519 public key", nameof(publicKeyPacket));

                        return ImplGetPublicKeyX509(EdECObjectIdentifiers.id_X25519, pEnc, 1);
                    }

                    // Legacy X448
                    if (PgpUtilities.IsX448(curveOid))
                    {
                        byte[] pEnc = BigIntegers.AsUnsignedByteArray(1 + X448.PointSize, ecdhK.EncodedPoint);
                        if (pEnc[0] != 0x40)
                            throw new ArgumentException("Invalid X448 public key", nameof(publicKeyPacket));

                        return ImplGetPublicKeyX509(EdECObjectIdentifiers.id_X448, pEnc, 1);
                    }

                    // NIST, Brainpool etc.
                    {
                        return ImplGetPublicKeyEC("ECDH", ecdhK);
                    }
                }
                // Modern X25519
                case PublicKeyAlgorithmTag.X25519:
                {
                    return ImplGetPublicKeyX509((X25519PublicBcpgKey)pubKey, EdECObjectIdentifiers.id_X25519);
                }
                // Modern X448
                case PublicKeyAlgorithmTag.X448:
                {
                    return ImplGetPublicKeyX509((X448PublicBcpgKey)pubKey, EdECObjectIdentifiers.id_X448);
                }
                case PublicKeyAlgorithmTag.ECDsa:
                {
                    return ImplGetPublicKeyEC("ECDSA", (ECDsaPublicBcpgKey)pubKey);
                }
                // Legacy EdDSA
                case PublicKeyAlgorithmTag.EdDsa_Legacy:
                {
                    EdDsaPublicBcpgKey eddsaK = (EdDsaPublicBcpgKey)pubKey;
                    var curveOid = eddsaK.CurveOid;

                    // Legacy Ed25519
                    if (EdECObjectIdentifiers.id_Ed25519.Equals(curveOid) ||
                        GnuObjectIdentifiers.Ed25519.Equals(curveOid))
                    {
                        byte[] pEnc = BigIntegers.AsUnsignedByteArray(1 + Ed25519.PublicKeySize, eddsaK.EncodedPoint);
                        if (pEnc[0] != 0x40)
                            throw new ArgumentException("Invalid Ed25519 public key", nameof(publicKeyPacket));

                        return ImplGetPublicKeyX509(EdECObjectIdentifiers.id_Ed25519, pEnc, 1);
                    }

                    // Legacy Ed448
                    if (EdECObjectIdentifiers.id_Ed448.Equals(curveOid))
                    {
                        byte[] pEnc = BigIntegers.AsUnsignedByteArray(1 + Ed448.PublicKeySize, eddsaK.EncodedPoint);
                        if (pEnc[0] != 0x40)
                            throw new ArgumentException("Invalid Ed448 public key", nameof(publicKeyPacket));

                        return ImplGetPublicKeyX509(EdECObjectIdentifiers.id_Ed448, pEnc, 1);
                    }

                    throw new ArgumentException("Invalid EdDSA public key", nameof(publicKeyPacket));
                }
                // Modern Ed22519
                case PublicKeyAlgorithmTag.Ed25519:
                {
                    return ImplGetPublicKeyX509((Ed25519PublicBcpgKey)pubKey, EdECObjectIdentifiers.id_Ed25519);
                }
                // Modern Ed448
                case PublicKeyAlgorithmTag.Ed448:
                {
                    return ImplGetPublicKeyX509((Ed448PublicBcpgKey)pubKey, EdECObjectIdentifiers.id_Ed448);
                }
                case PublicKeyAlgorithmTag.ElGamalEncrypt:
                case PublicKeyAlgorithmTag.ElGamalGeneral:
                {
                    ElGamalPublicBcpgKey elK = (ElGamalPublicBcpgKey)pubKey;
                    return new ElGamalPublicKeyParameters(elK.Y, new ElGamalParameters(elK.P, elK.G));
                }
                case PublicKeyAlgorithmTag.RsaEncrypt:
                case PublicKeyAlgorithmTag.RsaGeneral:
                case PublicKeyAlgorithmTag.RsaSign:
                {
                    RsaPublicBcpgKey rsaK = (RsaPublicBcpgKey)pubKey;
                    return new RsaKeyParameters(isPrivate: false, rsaK.Modulus, rsaK.PublicExponent);
                }
                default:
                    throw new PgpException("unknown public key algorithm encountered: " + publicKeyPacket.Algorithm);
                }
            }
            catch (Exception e) when (!(e is PgpException))
            {
                throw new PgpException("exception constructing public key", e);
            }
        }

        private static PgpKdfParameters ImplGetKdfParameters(DerObjectIdentifier curveOid)
        {
            if (PgpUtilities.IsX25519(curveOid) ||
                SecObjectIdentifiers.SecP256r1.Equals(curveOid) ||
                SecObjectIdentifiers.SecP256k1.Equals(curveOid) ||
                TeleTrusTObjectIdentifiers.BrainpoolP256R1.Equals(curveOid))
            {
                return DefaultKdfParameters128;
            }

            if (SecObjectIdentifiers.SecP384r1.Equals(curveOid) ||
                TeleTrusTObjectIdentifiers.BrainpoolP384R1.Equals(curveOid))
            {
                return DefaultKdfParameters192;
            }

            if (PgpUtilities.IsX448(curveOid) ||
                SecObjectIdentifiers.SecP521r1.Equals(curveOid) ||
                TeleTrusTObjectIdentifiers.BrainpoolP512R1.Equals(curveOid))
            {
                return DefaultKdfParameters256;
            }

            throw new ArgumentException($"unknown curve: {curveOid}", nameof(curveOid));
        }

        private static AsymmetricKeyParameter ImplGetPublicKeyX509(OctetArrayBcpgKey eddsaK,
            DerObjectIdentifier algorithm)
        {
            return PublicKeyFactory.CreateKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(algorithm),
                eddsaK.GetKey()));
        }

        private static AsymmetricKeyParameter ImplGetPublicKeyX509(DerObjectIdentifier algorithm, byte[] pEnc,
            int pEncOff)
        {
            return PublicKeyFactory.CreateKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(algorithm),
                Arrays.CopyOfRange(pEnc, pEncOff, pEnc.Length)));
        }

        private static ECNamedDomainParameters ImplGetParametersEC(ECPublicBcpgKey ecPub) =>
            ECNamedDomainParameters.LookupOid(ecPub.CurveOid);

        private static AsymmetricKeyParameter ImplGetPrivateKeyEC(string algorithm, ECPublicBcpgKey ecPub,
            ECSecretBcpgKey ecPriv)
        {
            ECNamedDomainParameters parameters = ImplGetParametersEC(ecPub);
            return new ECPrivateKeyParameters(algorithm, ecPriv.X, parameters);
        }

        private static AsymmetricKeyParameter ImplGetPublicKeyEC(string algorithm, ECPublicBcpgKey ecPub)
        {
            ECNamedDomainParameters parameters = ImplGetParametersEC(ecPub);
            ECPoint pubPoint = PgpUtilities.DecodePoint(ecPub.EncodedPoint, parameters.Curve);
            return new ECPublicKeyParameters(algorithm, pubPoint, parameters);
        }
    }
}
