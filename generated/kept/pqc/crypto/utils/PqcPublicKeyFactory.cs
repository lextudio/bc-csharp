using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.BC;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Pqc.Asn1;
using Org.BouncyCastle.Pqc.Crypto.Bike;
using Org.BouncyCastle.Pqc.Crypto.Cmce;
using Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;
using Org.BouncyCastle.Pqc.Crypto.Falcon;
using Org.BouncyCastle.Pqc.Crypto.Frodo;
using Org.BouncyCastle.Pqc.Crypto.Hqc;
using Org.BouncyCastle.Pqc.Crypto.Lms;
using Org.BouncyCastle.Pqc.Crypto.Ntru;
using Org.BouncyCastle.Pqc.Crypto.Picnic;
using Org.BouncyCastle.Pqc.Crypto.Saber;
using Org.BouncyCastle.Pqc.Crypto.SphincsPlus;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Utilities
{
    /// <summary>Factory for creating post-quantum public key objects from X.509 structures.</summary>
    public static class PqcPublicKeyFactory
    {
        private delegate AsymmetricKeyParameter Converter(SubjectPublicKeyInfo keyInfo, object defaultParams);

        private static Dictionary<DerObjectIdentifier, Converter> Converters =
            new Dictionary<DerObjectIdentifier, Converter>();

        static PqcPublicKeyFactory()
        {
            Converters[IPkcsObjectIdentifiers.IdAlgHssLmsHashsig] = LmsConverter;

            Converters[IBCObjectIdentifiers.mceliece348864_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece348864f_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece460896_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece460896f_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece6688128_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece6688128f_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece6960119_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece6960119f_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece8192128_r3] = CmceConverter;
            Converters[IBCObjectIdentifiers.mceliece8192128f_r3] = CmceConverter;

            Converters[IBCObjectIdentifiers.frodokem640aes] = FrodoConverter;
            Converters[IBCObjectIdentifiers.frodokem640shake] = FrodoConverter;
            Converters[IBCObjectIdentifiers.frodokem976aes] = FrodoConverter;
            Converters[IBCObjectIdentifiers.frodokem976shake] = FrodoConverter;
            Converters[IBCObjectIdentifiers.frodokem1344aes] = FrodoConverter;
            Converters[IBCObjectIdentifiers.frodokem1344shake] = FrodoConverter;

            Converters[IBCObjectIdentifiers.lightsaberkem128r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.saberkem128r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.firesaberkem128r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.lightsaberkem192r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.saberkem192r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.firesaberkem192r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.lightsaberkem256r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.saberkem256r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.firesaberkem256r3] = SaberConverter;
            Converters[IBCObjectIdentifiers.ulightsaberkemr3] = SaberConverter;
            Converters[IBCObjectIdentifiers.usaberkemr3] = SaberConverter;
            Converters[IBCObjectIdentifiers.ufiresaberkemr3] = SaberConverter;
            Converters[IBCObjectIdentifiers.lightsaberkem90sr3] = SaberConverter;
            Converters[IBCObjectIdentifiers.saberkem90sr3] = SaberConverter;
            Converters[IBCObjectIdentifiers.firesaberkem90sr3] = SaberConverter;
            Converters[IBCObjectIdentifiers.ulightsaberkem90sr3] = SaberConverter;
            Converters[IBCObjectIdentifiers.usaberkem90sr3] = SaberConverter;
            Converters[IBCObjectIdentifiers.ufiresaberkem90sr3] = SaberConverter;

            Converters[IBCObjectIdentifiers.picnic] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl1fs] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl1ur] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl3fs] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl3ur] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl5fs] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl5ur] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnic3l1] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnic3l3] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnic3l5] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl1full] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl3full] = PicnicConverter;
            Converters[IBCObjectIdentifiers.picnicl5full] = PicnicConverter;

            Converters.Add(IBCObjectIdentifiers.ntruhps2048509, NtruConverter);
            Converters.Add(IBCObjectIdentifiers.ntruhps2048677, NtruConverter);
            Converters.Add(IBCObjectIdentifiers.ntruhps4096821, NtruConverter);
            Converters.Add(IBCObjectIdentifiers.ntruhps40961229, NtruConverter);
            Converters.Add(IBCObjectIdentifiers.ntruhrss701, NtruConverter);
            Converters.Add(IBCObjectIdentifiers.ntruhrss1373, NtruConverter);

            Converters[IBCObjectIdentifiers.dilithium2] = DilithiumConverter;
            Converters[IBCObjectIdentifiers.dilithium3] = DilithiumConverter;
            Converters[IBCObjectIdentifiers.dilithium5] = DilithiumConverter;
            Converters[IBCObjectIdentifiers.dilithium2_aes] = DilithiumConverter;
            Converters[IBCObjectIdentifiers.dilithium3_aes] = DilithiumConverter;
            Converters[IBCObjectIdentifiers.dilithium5_aes] = DilithiumConverter;

            Converters[IBCObjectIdentifiers.falcon_512] = FalconConverter;
            Converters[IBCObjectIdentifiers.falcon_1024] = FalconConverter;

            Converters[IBCObjectIdentifiers.bike128] = BikeConverter;
            Converters[IBCObjectIdentifiers.bike192] = BikeConverter;
            Converters[IBCObjectIdentifiers.bike256] = BikeConverter;

            Converters[IBCObjectIdentifiers.hqc128] = HqcConverter;
            Converters[IBCObjectIdentifiers.hqc192] = HqcConverter;
            Converters[IBCObjectIdentifiers.hqc256] = HqcConverter;


            Converters[IBCObjectIdentifiers.sphincsPlus] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_128s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_128f_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_192s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_192f_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_256s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_256f_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3] = SphincsPlusConverter;

            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3_simple] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3_simple] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3_simple] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3_simple] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3_simple] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3_simple] = SphincsPlusConverter;

            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_128s] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_128f] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_128s] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_128f] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_192s] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_192f] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_192s] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_192f] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_256s] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_sha2_256f] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_256s] = SphincsPlusConverter;
            Converters[IBCObjectIdentifiers.sphincsPlus_shake_256f] = SphincsPlusConverter;
        }

        /// <summary> Create a public key from a SubjectPublicKeyInfo encoding</summary>
        /// <param name="keyInfoData"> the SubjectPublicKeyInfo encoding</param>
        /// <returns> the appropriate key parameter</returns>
        /// <exception cref="IOException"> on an error decoding the key</exception>
        public static AsymmetricKeyParameter CreateKey(byte[] keyInfoData) =>
            CreateKey(SubjectPublicKeyInfo.GetInstance(keyInfoData));

        /// <summary> Create a public key from a SubjectPublicKeyInfo encoding read from a stream</summary>
        /// <param name="inStr"> the stream to read the SubjectPublicKeyInfo encoding from</param>
        /// <returns>the appropriate key parameter</returns>
        /// <exception cref="IOException"> on an error decoding the key</exception>
        public static AsymmetricKeyParameter CreateKey(Stream inStr) =>
            CreateKey(SubjectPublicKeyInfo.GetInstance(Asn1Object.FromStream(inStr)));

        /// <summary> Create a public key from the passed in SubjectPublicKeyInfo</summary>
        /// <param name="keyInfo"> the SubjectPublicKeyInfo containing the key data</param>
        /// <returns> the appropriate key parameter</returns>
        /// <exception cref="IOException"> on an error decoding the key</exception>
        public static AsymmetricKeyParameter CreateKey(SubjectPublicKeyInfo keyInfo) =>
            CreateKey(keyInfo, null);

        /// <summary> Create a public key from the passed in SubjectPublicKeyInfo</summary>
        /// <param name="keyInfo"> the SubjectPublicKeyInfo containing the key data</param>
        /// <param name="defaultParams"> default parameters that might be needed.</param>
        /// <returns> the appropriate key parameter</returns>
        /// <exception cref="IOException"> on an error decoding the key</exception>
        public static AsymmetricKeyParameter CreateKey(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            var algID = keyInfo.Algorithm;
            var algOid = algID.Algorithm;

            if (!Converters.TryGetValue(algOid, out var converter))
                throw new IOException("algorithm identifier in public key not recognised: " + algOid);

            return converter(keyInfo, defaultParams);
        }

        internal static DilithiumPublicKeyParameters GetDilithiumPublicKey(DilithiumParameters dilithiumParameters,
            DerBitString publicKeyData)
        {
            byte[] publicKeyOctets = publicKeyData.Octets;
            try
            {
                Asn1Object obj = Asn1Object.FromByteArray(publicKeyOctets);
                if (obj is Asn1Sequence keySeq)
                {
                    return new DilithiumPublicKeyParameters(dilithiumParameters,
                        Asn1OctetString.GetInstance(keySeq[0]).GetOctets(),
                        Asn1OctetString.GetInstance(keySeq[1]).GetOctets());
                }
                else
                {
                    byte[] encKey = Asn1OctetString.GetInstance(obj).GetOctets();

                    return new DilithiumPublicKeyParameters(dilithiumParameters, encKey);
                }
            }
            catch (Exception)
            {
                // we're a raw encoding
                return new DilithiumPublicKeyParameters(dilithiumParameters, publicKeyOctets);
            }
        }

        private static AsymmetricKeyParameter LmsConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            DerBitString publicKey = keyInfo.PublicKey;

            if (publicKey.IsOctetAligned)
            {
                //int expectedLength = ???;

                //int bytesLength = publicKey.GetBytesLength();
                //if (bytesLength == expectedLength)
                //    return GetLmsKeyParameters(publicKey.GetOctets());

                // TODO[pqc] Remove support for legacy/prototype formats?
                //if (bytesLength > expectedLength)
                {
                    try
                    {
                        Asn1Object obj = Asn1Object.FromMemoryStream(publicKey.GetOctetMemoryStream());
                        if (obj is Asn1OctetString oct)
                        {
                            //if (oct.GetOctetsLength() == expectedLength)
                            {
                                return GetLmsKeyParameters(oct.GetOctets());
                            }
                        }
                    }
                    catch (Exception)
                    {
                    }
                }

                return GetLmsKeyParameters(publicKey.Octets);
            }

            throw new ArgumentException($"invalid LMS public key");
        }

        private static LmsKeyParameters GetLmsKeyParameters(byte[] keyEnc)
        {
            if (keyEnc.Length >= 4 && Pack.BE_To_UInt32(keyEnc, 0) == 1U)
                return LmsPublicKeyParameters.Parse(keyEnc, 4, keyEnc.Length - 4);

            return HssPublicKeyParameters.Parse(keyEnc);
        }

        private static AsymmetricKeyParameter SphincsPlusConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            try
            {
                byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();

                SphincsPlusParameters spParams = PqcUtilities.SphincsPlusParamsLookup(keyInfo.Algorithm.Algorithm);

                return new SphincsPlusPublicKeyParameters(spParams, Arrays.CopyOfRange(keyEnc, 4, keyEnc.Length));
            }
            catch (Exception)
            {
                byte[] keyEnc = keyInfo.PublicKey.Octets;

                SphincsPlusParameters spParams = PqcUtilities.SphincsPlusParamsLookup(keyInfo.Algorithm.Algorithm);

                return new SphincsPlusPublicKeyParameters(spParams, keyEnc);
            }
        }

        private static AsymmetricKeyParameter CmceConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            byte[] keyEnc = CmcePublicKey.GetInstance(keyInfo.ParsePublicKey()).T;

            CmceParameters spParams = PqcUtilities.McElieceParamsLookup(keyInfo.Algorithm.Algorithm);

            return new CmcePublicKeyParameters(spParams, keyEnc);
        }

        private static AsymmetricKeyParameter FrodoConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();

            FrodoParameters fParams = PqcUtilities.FrodoParamsLookup(keyInfo.Algorithm.Algorithm);

            return new FrodoPublicKeyParameters(fParams, keyEnc);
        }

        private static AsymmetricKeyParameter SaberConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            byte[] keyEnc = Asn1OctetString.GetInstance(
                Asn1Sequence.GetInstance(keyInfo.ParsePublicKey())[0]).GetOctets();

            SaberParameters saberParams = PqcUtilities.SaberParamsLookup(keyInfo.Algorithm.Algorithm);

            return new SaberPublicKeyParameters(saberParams, keyEnc);
        }

        private static AsymmetricKeyParameter PicnicConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();

            PicnicParameters picnicParams = PqcUtilities.PicnicParamsLookup(keyInfo.Algorithm.Algorithm);

            return new PicnicPublicKeyParameters(picnicParams, keyEnc);
        }

        private static AsymmetricKeyParameter DilithiumConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            var dilithiumParameters = PqcUtilities.DilithiumParamsLookup(keyInfo.Algorithm.Algorithm);

            return GetDilithiumPublicKey(dilithiumParameters, publicKeyData: keyInfo.PublicKey);
        }

        private static AsymmetricKeyParameter NtruConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            var ntruParameters = PqcUtilities.NtruParamsLookup(keyInfo.Algorithm.Algorithm);

            return GetNtruPublicKey(ntruParameters, keyInfo.PublicKey);
        }

        private static NtruPublicKeyParameters GetNtruPublicKey(NtruParameters ntruParameters, DerBitString publicKey)
        {
            if (publicKey.IsOctetAligned)
            {
                int expectedLength = ntruParameters.GetPublicKeyLength();

                int bytesLength = publicKey.BytesLength;
                if (bytesLength == expectedLength)
                    // TODO[pqc] Avoid redundant copies?
                    return NtruPublicKeyParameters.FromEncoding(ntruParameters, encoding: publicKey.Octets);

                // TODO[pqc] Remove support for legacy/prototype formats?
                if (bytesLength > expectedLength)
                {
                    try
                    {
                        Asn1Object obj = Asn1Object.FromMemoryStream(publicKey.GetOctetMemoryStream());
                        if (obj is Asn1OctetString oct && oct.OctetsLength == expectedLength)
                            return NtruPublicKeyParameters.FromEncoding(ntruParameters, encoding: oct.GetOctets());
                    }
                    catch (Exception)
                    {
                    }
                }
            }

            throw new ArgumentException($"invalid {ntruParameters.Name} public key");
        }

        private static AsymmetricKeyParameter FalconConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            FalconParameters falconParams = PqcUtilities.FalconParamsLookup(keyInfo.Algorithm.Algorithm);

            try
            {
                Asn1Object obj = keyInfo.ParsePublicKey();
                if (obj is Asn1Sequence)
                {
                    byte[] keyEnc = Asn1OctetString.GetInstance(Asn1Sequence.GetInstance(obj)[0]).GetOctets();

                    return new FalconPublicKeyParameters(falconParams, keyEnc);
                }
                else
                {
                    // header byte + h
                    byte[] keyEnc = Asn1OctetString.GetInstance(obj).GetOctets();

                    if (keyEnc[0] != (byte)(0x00 + falconParams.LogN))
                    {
                        throw new ArgumentException("byte[] enc of Falcon h value not tagged correctly");
                    }
                    return new FalconPublicKeyParameters(falconParams, Arrays.CopyOfRange(keyEnc, 1, keyEnc.Length));
                }
            }
            catch (Exception)
            {
                // raw encoding
                byte[] keyEnc = keyInfo.PublicKey.Octets;

                if (keyEnc[0] != (byte)(0x00 + falconParams.LogN))
                {
                    throw new ArgumentException("byte[] enc of Falcon h value not tagged correctly");
                }
                return new FalconPublicKeyParameters(falconParams, Arrays.CopyOfRange(keyEnc, 1, keyEnc.Length));
            }
        }

        private static AsymmetricKeyParameter BikeConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            try
            {
                byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();

                BikeParameters bikeParams = PqcUtilities.BikeParamsLookup(keyInfo.Algorithm.Algorithm);

                return new BikePublicKeyParameters(bikeParams, keyEnc);
            }
            catch (Exception)
            {
                byte[] keyEnc = keyInfo.PublicKey.Octets;

                BikeParameters bikeParams = PqcUtilities.BikeParamsLookup(keyInfo.Algorithm.Algorithm);

                return new BikePublicKeyParameters(bikeParams, keyEnc);
            }
        }

        private static AsymmetricKeyParameter HqcConverter(SubjectPublicKeyInfo keyInfo, object defaultParams)
        {
            try
            {
                byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();

                HqcParameters hqcParams = PqcUtilities.HqcParamsLookup(keyInfo.Algorithm.Algorithm);

                return new HqcPublicKeyParameters(hqcParams, keyEnc);
            }
            catch (Exception)
            {
                // raw encoding
                byte[] keyEnc = keyInfo.PublicKey.Octets;

                HqcParameters hqcParams = PqcUtilities.HqcParamsLookup(keyInfo.Algorithm.Algorithm);

                return new HqcPublicKeyParameters(hqcParams, keyEnc);
            }
        }
    }
}
