using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.Kisa;
using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Ntt;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.IO;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO;
using Org.BouncyCastle.X509;

namespace Org.BouncyCastle.Cms
{
    internal class CmsEnvelopedHelper
    {
        private static readonly Dictionary<DerObjectIdentifier, int> FixedKeySizes =
            new Dictionary<DerObjectIdentifier, int>();
        private static readonly Dictionary<string, string> Rfc3211WrapperNames = new Dictionary<string, string>();

        static CmsEnvelopedHelper()
        {
            FixedKeySizes.Add(MiscObjectIdentifiers.cast5CBC, 128);
            FixedKeySizes.Add(MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC, 128);

            FixedKeySizes.Add(IPkcsObjectIdentifiers.DesEde3Cbc, 192);
            FixedKeySizes.Add(IPkcsObjectIdentifiers.IdAlgCms3DesWrap, 192);

            FixedKeySizes.Add(IPkcsObjectIdentifiers.PbeWithSha1AndDesCbc, 64);
            FixedKeySizes.Add(IPkcsObjectIdentifiers.PbeWithMD5AndDesCbc, 64);

            FixedKeySizes.Add(INistObjectIdentifiers.IdAes128Cbc, 128);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes192Cbc, 192);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes256Cbc, 256);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes128Gcm, 128);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes192Gcm, 192);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes256Gcm, 256);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes128Ccm, 128);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes192Ccm, 192);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes256Ccm, 256);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes128GMac, 128);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes192GMac, 192);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes256GMac, 256);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes128Wrap, 128);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes192Wrap, 192);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes256Wrap, 256);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes128WrapPad, 128);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes192WrapPad, 192);
            FixedKeySizes.Add(INistObjectIdentifiers.IdAes256WrapPad, 256);

            FixedKeySizes.Add(INttObjectIdentifiers.IdCamellia128Cbc, 128);
            FixedKeySizes.Add(INttObjectIdentifiers.IdCamellia192Cbc, 192);
            FixedKeySizes.Add(INttObjectIdentifiers.IdCamellia256Cbc, 256);
            FixedKeySizes.Add(INttObjectIdentifiers.IdCamellia128Wrap, 128);
            FixedKeySizes.Add(INttObjectIdentifiers.IdCamellia192Wrap, 192);
            FixedKeySizes.Add(INttObjectIdentifiers.IdCamellia256Wrap, 256);

            FixedKeySizes.Add(IKisaObjectIdentifiers.IdSeedCbc, 128);

            FixedKeySizes.Add(IOiwObjectIdentifiers.DesCbc, 64);

            FixedKeySizes.Add(ICryptoProObjectIdentifiers.GostR28147Gcfb, 256);

            FixedKeySizes.Add(IGMObjectIdentifiers.sms4_cbc, 128);

            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Aes128Cbc, "AESRFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Aes192Cbc, "AESRFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Aes256Cbc, "AESRFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Camellia128Cbc, "CAMELLIARFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Camellia192Cbc, "CAMELLIARFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.Camellia256Cbc, "CAMELLIARFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.DesCbc, "DESRFC3211WRAP");
            Rfc3211WrapperNames.Add(CmsEnvelopedGenerator.DesEde3Cbc, "DESEDERFC3211WRAP");
        }

        internal static RecipientInformationStore BuildRecipientInformationStore(Asn1Set recipientInfos,
            CmsSecureReadable secureReadable)
        {
            var infos = new List<RecipientInformation>();
            for (int i = 0; i != recipientInfos.Count; i++)
            {
                RecipientInfo info = RecipientInfo.GetInstance(recipientInfos[i]);

                ReadRecipientInfo(infos, info, secureReadable);
            }
            return new RecipientInformationStore(infos);
        }

        internal static int GetKeySize(DerObjectIdentifier oid)
        {
            if (oid == null)
                throw new ArgumentNullException(nameof(oid));

            if (!FixedKeySizes.TryGetValue(oid, out var keySize))
                throw new ArgumentException("no key size for " + oid, nameof(oid));

            return keySize;
        }

        internal static string GetRfc3211WrapperName(string oid)
        {
            if (oid == null)
                throw new ArgumentNullException(nameof(oid));

            if (!Rfc3211WrapperNames.TryGetValue(oid, out var name))
                throw new ArgumentException("no name for " + oid, nameof(oid));

            return name;
        }

        private static void ReadRecipientInfo(List<RecipientInformation> infos, RecipientInfo info,
            CmsSecureReadable secureReadable)
        {
            Asn1Encodable recipInfo = info.Info;
            if (recipInfo is KeyTransRecipientInfo keyTransRecipientInfo)
            {
                infos.Add(new KeyTransRecipientInformation(keyTransRecipientInfo, secureReadable));
            }
            else if (recipInfo is KekRecipientInfo kekRecipientInfo)
            {
                infos.Add(new KekRecipientInformation(kekRecipientInfo, secureReadable));
            }
            else if (recipInfo is KeyAgreeRecipientInfo keyAgreeRecipientInfo)
            {
                KeyAgreeRecipientInformation.ReadRecipientInfo(infos, keyAgreeRecipientInfo, secureReadable);
            }
            else if (recipInfo is PasswordRecipientInfo passwordRecipientInfo)
            {
                infos.Add(new PasswordRecipientInformation(passwordRecipientInfo, secureReadable));
            }
            else if (recipInfo is OtherRecipientInfo otherRecipientInfo)
            {
                if (ICmsObjectIdentifiers.id_ori_kem.Equals(otherRecipientInfo.OriType))
                {
                    //var kemRecipientInfo =
                    KemRecipientInfo.GetInstance(otherRecipientInfo.OriValue);

                    // TODO[cms] Add support
                    //infos.Add(new KemRecipientInformation(kemRecipientInfo, secureReadable));
                }
            }
        }

        internal abstract class CmsDefaultSecureReadable
            : CmsSecureReadable
        {
            protected readonly DerObjectIdentifier m_contentType;
            protected readonly ICmsReadable m_readable;
            protected Asn1Set m_authAttrSet;

            protected CmsDefaultSecureReadable(DerObjectIdentifier contentType, ICmsReadable readable)
            {
                m_contentType = contentType ?? throw new ArgumentNullException(nameof(contentType));
                m_readable = readable ?? throw new ArgumentNullException(nameof(readable));
            }

            public abstract AlgorithmIdentifier Algorithm { get; }

            public Asn1Set AuthAttrSet
            {
                get { return m_authAttrSet; }
                set { m_authAttrSet = value; }
            }

            public DerObjectIdentifier ContentType => m_contentType;

		    public abstract object CryptoObject { get; }

            public abstract ICmsReadable GetReadable(KeyParameter key);
        }

        internal class CmsAuthenticatedSecureReadable
            : CmsDefaultSecureReadable
        {
            private readonly AlgorithmIdentifier m_algorithm;
            private IMac m_mac;

            internal CmsAuthenticatedSecureReadable(AlgorithmIdentifier algorithm, DerObjectIdentifier contentType,
                ICmsReadable readable)
                : base(contentType, readable)
            {
                m_algorithm = algorithm ?? throw new ArgumentNullException(nameof(algorithm));
            }

            public override AlgorithmIdentifier Algorithm => m_algorithm;

            public override object CryptoObject => m_mac;

            public override ICmsReadable GetReadable(KeyParameter sKey)
            {
                string macAlg = m_algorithm.Algorithm.Id;
                //Asn1Object sParams = this.algorithm.Parameters.ToAsn1Object();

                try
                {
                    m_mac = MacUtilities.GetMac(macAlg);

                    // FIXME Support for MAC algorithm parameters similar to cipher parameters
                    //ASN1Object sParams = (ASN1Object)macAlg.getParameters();

                    //if (X509Utilities.IsAbsentParameters(sParams))
                    {
                        m_mac.Init(sKey);
                    }
                    //else
                    //{
                    //    AlgorithmParameters params = CMSEnvelopedHelper.INSTANCE.createAlgorithmParameters(macAlg.getObjectId().getId(), provider);
                    //        params.init(sParams.getEncoded(), "ASN.1");
                    //    mac.init(sKey, params.getParameterSpec(IvParameterSpec.class));
                    //}

                    //Asn1Object asn1Params = asn1Enc?.ToAsn1Object();

                    //ICipherParameters cipherParameters = sKey;

                    //if (X509Utilities.IsAbsentParameters(asn1Params))
                    //{
                    //    var algOid = macAlg.Algorithm;

                    //    if (PkcsObjectIdentifiers.DesEde3Cbc.Equals(algOid) ||
                    //        MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC.Equals(algOid) ||
                    //        MiscObjectIdentifiers.cast5CBC.Equals(algOid))
                    //    {
                    //        cipherParameters = new ParametersWithIV(cipherParameters, new byte[8]);
                    //    }
                    //}
                    //else
                    //{
                    //    cipherParameters = ParameterUtilities.GetCipherParameters(macAlg.Algorithm, cipherParameters,
                    //        asn1Params);
                    //}

                    //mac.Init(cipherParameters);
                }
                catch (SecurityUtilityException e)
                {
                    throw new CmsException("couldn't create cipher.", e);
                }
                catch (InvalidKeyException e)
                {
                    throw new CmsException("key invalid in message.", e);
                }
                catch (IOException e)
                {
                    throw new CmsException("error decoding algorithm parameters.", e);
                }

                try
                {
                    return new CmsProcessableInputStream(
                        new TeeInputStream(
                            m_readable.InputStream,
                            new MacSink(m_mac)));
                }
                catch (IOException e)
                {
                    throw new CmsException("error reading content.", e);
                }
            }
        }

        internal class CmsDigestAuthenticatedSecureReadable
            : CmsDefaultSecureReadable
        {
            private readonly AlgorithmIdentifier m_digestAlgorithm;
            private readonly IDigest m_digest;

            internal CmsDigestAuthenticatedSecureReadable(AlgorithmIdentifier digestAlgorithm,
                DerObjectIdentifier contentType, ICmsReadable readable)
                : base(contentType, readable)
            {
                m_digestAlgorithm = digestAlgorithm ?? throw new ArgumentNullException(nameof(digestAlgorithm));
                m_digest = DigestUtilities.GetDigest(m_digestAlgorithm);
            }

            public override AlgorithmIdentifier Algorithm => m_digestAlgorithm;

            public override object CryptoObject => m_digest;

            public override ICmsReadable GetReadable(KeyParameter sKey)
            {
                throw new NotImplementedException();
            }
        }

        internal class CmsEnvelopedSecureReadable
            : CmsDefaultSecureReadable
        {
            private readonly AlgorithmIdentifier m_algorithm;

            private IBufferedCipher m_cipher;

            internal CmsEnvelopedSecureReadable(AlgorithmIdentifier algorithm, DerObjectIdentifier contentType,
                ICmsReadable readable)
                : base(contentType, readable)
            {
                m_algorithm = algorithm ?? throw new ArgumentNullException(nameof(algorithm));
            }

            public override AlgorithmIdentifier Algorithm => m_algorithm;

            public override object CryptoObject => m_cipher;

            public override ICmsReadable GetReadable(KeyParameter sKey)
            {
                try
                {
                    m_cipher = CipherUtilities.GetCipher(m_algorithm.Algorithm);

                    Asn1Object asn1Params = m_algorithm.Parameters?.ToAsn1Object();

                    ICipherParameters cipherParameters = sKey;

                    if (X509Utilities.IsAbsentParameters(asn1Params))
                    {
                        var algOid = m_algorithm.Algorithm;

                        if (IPkcsObjectIdentifiers.DesEde3Cbc.Equals(algOid) ||
                            MiscObjectIdentifiers.as_sys_sec_alg_ideaCBC.Equals(algOid) ||
                            MiscObjectIdentifiers.cast5CBC.Equals(algOid))
                        {
                            cipherParameters = ParametersWithIV.Create<byte>(cipherParameters, 8, 0,
                                (bytes, state) => bytes.Fill(state));
                        }
                    }
                    else
                    {
                        cipherParameters = ParameterUtilities.GetCipherParameters(m_algorithm.Algorithm,
                            cipherParameters, asn1Params);
                    }

                    m_cipher.Init(forEncryption: false, cipherParameters);
                }
                catch (SecurityUtilityException e)
                {
                    throw new CmsException("couldn't create cipher.", e);
                }
                catch (InvalidKeyException e)
                {
                    throw new CmsException("key invalid in message.", e);
                }
                catch (IOException e)
                {
                    throw new CmsException("error decoding algorithm parameters.", e);
                }

                try
                {
                    return new CmsProcessableInputStream(
                        new CipherStream(m_readable.InputStream, m_cipher, null));
                }
                catch (IOException e)
                {
                    throw new CmsException("error reading content.", e);
                }
            }
        }
    }
}
