using System;
using System.IO;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.IO;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpPbeEncryptedData
    {

        /// <exception cref="PgpException" />
        private KeyParameter GetSessionKey(byte[] rawPassPhrase, bool clearPassPhrase)
        {
            //byte[] key = dataDecryptorFactory.makeKeyFromPassPhrase(keyData.getEncAlgorithm(), keyData.getS2K());
            KeyParameter key = PgpUtilities.DoMakeKeyFromPassPhrase(keyData.EncAlgorithm, keyData.S2k, rawPassPhrase,
                clearPassPhrase);

            throw new NotImplementedException();

            //int version = Version;
            //switch (version)
            //{
            //case SymmetricKeyEncSessionPacket.Version4:
            //{
            //    byte[] sessionData = dataDecryptorFactory.recoverSessionData(keyData.getEncAlgorithm(), key, keyData.getSecKeyData());
            //    int sessionKeyAlg = sessionData[0] & 0xff;
            //    byte[] sessionKey = Arrays.copyOfRange(sessionData, 1, sessionData.length);
            //    return new PGPSessionKey(sessionKeyAlg, sessionKey);
            //}
            //case SymmetricKeyEncSessionPacket.Version5:
            //case SymmetricKeyEncSessionPacket.Version6:
            //{
            //    int sessionKeyAlg = getSymmetricAlgorithm(dataDecryptorFactory);
            //    byte[] sessionKey = dataDecryptorFactory.recoverAEADEncryptedSessionData(keyData, key);
            //    return new PGPSessionKey(sessionKeyAlg, sessionKey);
            //}
            //default:
            //    throw new UnsupportedPacketVersionException("Unsupported packet version: " + version);
            //}
        }
    }
}
