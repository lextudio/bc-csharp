using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.BC;
using Org.BouncyCastle.Pqc.Crypto.Bike;
using Org.BouncyCastle.Pqc.Crypto.Cmce;
using Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;
using Org.BouncyCastle.Pqc.Crypto.Falcon;
using Org.BouncyCastle.Pqc.Crypto.Frodo;
using Org.BouncyCastle.Pqc.Crypto.Hqc;
using Org.BouncyCastle.Pqc.Crypto.Ntru;
using Org.BouncyCastle.Pqc.Crypto.Picnic;
using Org.BouncyCastle.Pqc.Crypto.Saber;
using Org.BouncyCastle.Pqc.Crypto.SphincsPlus;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Pqc.Crypto.Utilities
{
    internal class PqcUtilities
    {
        private readonly static Dictionary<CmceParameters, DerObjectIdentifier> mcElieceOids = new Dictionary<CmceParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, CmceParameters> mcElieceParams = new Dictionary<DerObjectIdentifier, CmceParameters>();

        private readonly static Dictionary<FrodoParameters, DerObjectIdentifier> frodoOids = new Dictionary<FrodoParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, FrodoParameters> frodoParams = new Dictionary<DerObjectIdentifier, FrodoParameters>();

        private readonly static Dictionary<SaberParameters, DerObjectIdentifier> saberOids = new Dictionary<SaberParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, SaberParameters> saberParams = new Dictionary<DerObjectIdentifier, SaberParameters>();

        private readonly static Dictionary<PicnicParameters, DerObjectIdentifier> picnicOids = new Dictionary<PicnicParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, PicnicParameters> picnicParams = new Dictionary<DerObjectIdentifier, PicnicParameters>();

        private readonly static Dictionary<DilithiumParameters, DerObjectIdentifier> dilithiumOids = new Dictionary<DilithiumParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, DilithiumParameters> dilithiumParams = new Dictionary<DerObjectIdentifier, DilithiumParameters>();

        private readonly static Dictionary<FalconParameters, DerObjectIdentifier> falconOids = new Dictionary<FalconParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, FalconParameters> falconParams = new Dictionary<DerObjectIdentifier, FalconParameters>();

        private readonly static Dictionary<BikeParameters, DerObjectIdentifier> bikeOids = new Dictionary<BikeParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, BikeParameters> bikeParams = new Dictionary<DerObjectIdentifier, BikeParameters>();

        private readonly static Dictionary<HqcParameters, DerObjectIdentifier> hqcOids = new Dictionary<HqcParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, HqcParameters> hqcParams = new Dictionary<DerObjectIdentifier, HqcParameters>();

        private readonly static Dictionary<SphincsPlusParameters, DerObjectIdentifier> sphincsPlusOids = new Dictionary<SphincsPlusParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, SphincsPlusParameters> sphincsPlusParams = new Dictionary<DerObjectIdentifier, SphincsPlusParameters>();

        private readonly static Dictionary<NtruParameters, DerObjectIdentifier> ntruOids = new Dictionary<NtruParameters, DerObjectIdentifier>();
        private readonly static Dictionary<DerObjectIdentifier, NtruParameters> ntruParams = new Dictionary<DerObjectIdentifier, NtruParameters>();

        static PqcUtilities()
        {
            // CMCE
            mcElieceOids[CmceParameters.mceliece348864r3] = IBCObjectIdentifiers.mceliece348864_r3;
            mcElieceOids[CmceParameters.mceliece348864fr3] = IBCObjectIdentifiers.mceliece348864f_r3;
            mcElieceOids[CmceParameters.mceliece460896r3] = IBCObjectIdentifiers.mceliece460896_r3;
            mcElieceOids[CmceParameters.mceliece460896fr3] = IBCObjectIdentifiers.mceliece460896f_r3;
            mcElieceOids[CmceParameters.mceliece6688128r3] = IBCObjectIdentifiers.mceliece6688128_r3;
            mcElieceOids[CmceParameters.mceliece6688128fr3] = IBCObjectIdentifiers.mceliece6688128f_r3;
            mcElieceOids[CmceParameters.mceliece6960119r3] = IBCObjectIdentifiers.mceliece6960119_r3;
            mcElieceOids[CmceParameters.mceliece6960119fr3] = IBCObjectIdentifiers.mceliece6960119f_r3;
            mcElieceOids[CmceParameters.mceliece8192128r3] = IBCObjectIdentifiers.mceliece8192128_r3;
            mcElieceOids[CmceParameters.mceliece8192128fr3] = IBCObjectIdentifiers.mceliece8192128f_r3;

            mcElieceParams[IBCObjectIdentifiers.mceliece348864_r3] = CmceParameters.mceliece348864r3;
            mcElieceParams[IBCObjectIdentifiers.mceliece348864f_r3] = CmceParameters.mceliece348864fr3;
            mcElieceParams[IBCObjectIdentifiers.mceliece460896_r3] = CmceParameters.mceliece460896r3;
            mcElieceParams[IBCObjectIdentifiers.mceliece460896f_r3] = CmceParameters.mceliece460896fr3;
            mcElieceParams[IBCObjectIdentifiers.mceliece6688128_r3] = CmceParameters.mceliece6688128r3;
            mcElieceParams[IBCObjectIdentifiers.mceliece6688128f_r3] = CmceParameters.mceliece6688128fr3;
            mcElieceParams[IBCObjectIdentifiers.mceliece6960119_r3] = CmceParameters.mceliece6960119r3;
            mcElieceParams[IBCObjectIdentifiers.mceliece6960119f_r3] = CmceParameters.mceliece6960119fr3;
            mcElieceParams[IBCObjectIdentifiers.mceliece8192128_r3] = CmceParameters.mceliece8192128r3;
            mcElieceParams[IBCObjectIdentifiers.mceliece8192128f_r3] = CmceParameters.mceliece8192128fr3;

            frodoOids[FrodoParameters.frodokem640aes] = IBCObjectIdentifiers.frodokem640aes;
            frodoOids[FrodoParameters.frodokem640shake] = IBCObjectIdentifiers.frodokem640shake;
            frodoOids[FrodoParameters.frodokem976aes] = IBCObjectIdentifiers.frodokem976aes;
            frodoOids[FrodoParameters.frodokem976shake] = IBCObjectIdentifiers.frodokem976shake;
            frodoOids[FrodoParameters.frodokem1344aes] = IBCObjectIdentifiers.frodokem1344aes;
            frodoOids[FrodoParameters.frodokem1344shake] = IBCObjectIdentifiers.frodokem1344shake;

            frodoParams[IBCObjectIdentifiers.frodokem640aes] = FrodoParameters.frodokem640aes;
            frodoParams[IBCObjectIdentifiers.frodokem640shake] = FrodoParameters.frodokem640shake;
            frodoParams[IBCObjectIdentifiers.frodokem976aes] = FrodoParameters.frodokem976aes;
            frodoParams[IBCObjectIdentifiers.frodokem976shake] = FrodoParameters.frodokem976shake;
            frodoParams[IBCObjectIdentifiers.frodokem1344aes] = FrodoParameters.frodokem1344aes;
            frodoParams[IBCObjectIdentifiers.frodokem1344shake] = FrodoParameters.frodokem1344shake;

            saberOids[SaberParameters.lightsaberkem128r3] = IBCObjectIdentifiers.lightsaberkem128r3;
            saberOids[SaberParameters.saberkem128r3] = IBCObjectIdentifiers.saberkem128r3;
            saberOids[SaberParameters.firesaberkem128r3] = IBCObjectIdentifiers.firesaberkem128r3;
            saberOids[SaberParameters.lightsaberkem192r3] = IBCObjectIdentifiers.lightsaberkem192r3;
            saberOids[SaberParameters.saberkem192r3] = IBCObjectIdentifiers.saberkem192r3;
            saberOids[SaberParameters.firesaberkem192r3] = IBCObjectIdentifiers.firesaberkem192r3;
            saberOids[SaberParameters.lightsaberkem256r3] = IBCObjectIdentifiers.lightsaberkem256r3;
            saberOids[SaberParameters.saberkem256r3] = IBCObjectIdentifiers.saberkem256r3;
            saberOids[SaberParameters.firesaberkem256r3] = IBCObjectIdentifiers.firesaberkem256r3;
            saberOids[SaberParameters.ulightsaberkemr3] = IBCObjectIdentifiers.ulightsaberkemr3;
            saberOids[SaberParameters.usaberkemr3] = IBCObjectIdentifiers.usaberkemr3;
            saberOids[SaberParameters.ufiresaberkemr3] = IBCObjectIdentifiers.ufiresaberkemr3;
            saberOids[SaberParameters.lightsaberkem90sr3] = IBCObjectIdentifiers.lightsaberkem90sr3;
            saberOids[SaberParameters.saberkem90sr3] = IBCObjectIdentifiers.saberkem90sr3;
            saberOids[SaberParameters.firesaberkem90sr3] = IBCObjectIdentifiers.firesaberkem90sr3;
            saberOids[SaberParameters.ulightsaberkem90sr3] = IBCObjectIdentifiers.ulightsaberkem90sr3;
            saberOids[SaberParameters.usaberkem90sr3] = IBCObjectIdentifiers.usaberkem90sr3;
            saberOids[SaberParameters.ufiresaberkem90sr3] = IBCObjectIdentifiers.ufiresaberkem90sr3;

            saberParams[IBCObjectIdentifiers.lightsaberkem128r3] = SaberParameters.lightsaberkem128r3;
            saberParams[IBCObjectIdentifiers.saberkem128r3] = SaberParameters.saberkem128r3;
            saberParams[IBCObjectIdentifiers.firesaberkem128r3] = SaberParameters.firesaberkem128r3;
            saberParams[IBCObjectIdentifiers.lightsaberkem192r3] = SaberParameters.lightsaberkem192r3;
            saberParams[IBCObjectIdentifiers.saberkem192r3] = SaberParameters.saberkem192r3;
            saberParams[IBCObjectIdentifiers.firesaberkem192r3] = SaberParameters.firesaberkem192r3;
            saberParams[IBCObjectIdentifiers.lightsaberkem256r3] = SaberParameters.lightsaberkem256r3;
            saberParams[IBCObjectIdentifiers.saberkem256r3] = SaberParameters.saberkem256r3;
            saberParams[IBCObjectIdentifiers.firesaberkem256r3] = SaberParameters.firesaberkem256r3;
            saberParams[IBCObjectIdentifiers.ulightsaberkemr3] = SaberParameters.ulightsaberkemr3;
            saberParams[IBCObjectIdentifiers.usaberkemr3] = SaberParameters.usaberkemr3;
            saberParams[IBCObjectIdentifiers.ufiresaberkemr3] = SaberParameters.ufiresaberkemr3;
            saberParams[IBCObjectIdentifiers.lightsaberkem90sr3] = SaberParameters.lightsaberkem90sr3;
            saberParams[IBCObjectIdentifiers.saberkem90sr3] = SaberParameters.saberkem90sr3;
            saberParams[IBCObjectIdentifiers.firesaberkem90sr3] = SaberParameters.firesaberkem90sr3;
            saberParams[IBCObjectIdentifiers.ulightsaberkem90sr3] = SaberParameters.ulightsaberkem90sr3;
            saberParams[IBCObjectIdentifiers.usaberkem90sr3] = SaberParameters.usaberkem90sr3;
            saberParams[IBCObjectIdentifiers.ufiresaberkem90sr3] = SaberParameters.ufiresaberkem90sr3;

            picnicOids[PicnicParameters.picnicl1fs] = IBCObjectIdentifiers.picnicl1fs;
            picnicOids[PicnicParameters.picnicl1ur] = IBCObjectIdentifiers.picnicl1ur;
            picnicOids[PicnicParameters.picnicl3fs] = IBCObjectIdentifiers.picnicl3fs;
            picnicOids[PicnicParameters.picnicl3ur] = IBCObjectIdentifiers.picnicl3ur;
            picnicOids[PicnicParameters.picnicl5fs] = IBCObjectIdentifiers.picnicl5fs;
            picnicOids[PicnicParameters.picnicl5ur] = IBCObjectIdentifiers.picnicl5ur;
            picnicOids[PicnicParameters.picnic3l1] = IBCObjectIdentifiers.picnic3l1;
            picnicOids[PicnicParameters.picnic3l3] = IBCObjectIdentifiers.picnic3l3;
            picnicOids[PicnicParameters.picnic3l5] = IBCObjectIdentifiers.picnic3l5;
            picnicOids[PicnicParameters.picnicl1full] = IBCObjectIdentifiers.picnicl1full;
            picnicOids[PicnicParameters.picnicl3full] = IBCObjectIdentifiers.picnicl3full;
            picnicOids[PicnicParameters.picnicl5full] = IBCObjectIdentifiers.picnicl5full;

            picnicParams[IBCObjectIdentifiers.picnicl1fs] = PicnicParameters.picnicl1fs;
            picnicParams[IBCObjectIdentifiers.picnicl1ur] = PicnicParameters.picnicl1ur;
            picnicParams[IBCObjectIdentifiers.picnicl3fs] = PicnicParameters.picnicl3fs;
            picnicParams[IBCObjectIdentifiers.picnicl3ur] = PicnicParameters.picnicl3ur;
            picnicParams[IBCObjectIdentifiers.picnicl5fs] = PicnicParameters.picnicl5fs;
            picnicParams[IBCObjectIdentifiers.picnicl5ur] = PicnicParameters.picnicl5ur;
            picnicParams[IBCObjectIdentifiers.picnic3l1] = PicnicParameters.picnic3l1;
            picnicParams[IBCObjectIdentifiers.picnic3l3] = PicnicParameters.picnic3l3;
            picnicParams[IBCObjectIdentifiers.picnic3l5] = PicnicParameters.picnic3l5;
            picnicParams[IBCObjectIdentifiers.picnicl1full] = PicnicParameters.picnicl1full;
            picnicParams[IBCObjectIdentifiers.picnicl3full] = PicnicParameters.picnicl3full;
            picnicParams[IBCObjectIdentifiers.picnicl5full] = PicnicParameters.picnicl5full;

            ntruOids[NtruParameters.NtruHps2048509] = IBCObjectIdentifiers.ntruhps2048509;
            ntruOids[NtruParameters.NtruHps2048677] = IBCObjectIdentifiers.ntruhps2048677;
            ntruOids[NtruParameters.NtruHps4096821] = IBCObjectIdentifiers.ntruhps4096821;
            ntruOids[NtruParameters.NtruHps40961229] = IBCObjectIdentifiers.ntruhps40961229;
            ntruOids[NtruParameters.NtruHrss701] = IBCObjectIdentifiers.ntruhrss701;
            ntruOids[NtruParameters.NtruHrss1373] = IBCObjectIdentifiers.ntruhrss1373;

            ntruParams.Add(IBCObjectIdentifiers.ntruhps2048509, NtruParameters.NtruHps2048509);
            ntruParams.Add(IBCObjectIdentifiers.ntruhps2048677, NtruParameters.NtruHps2048677);
            ntruParams.Add(IBCObjectIdentifiers.ntruhps4096821, NtruParameters.NtruHps4096821);
            ntruParams.Add(IBCObjectIdentifiers.ntruhps40961229, NtruParameters.NtruHps40961229);
            ntruParams.Add(IBCObjectIdentifiers.ntruhrss701, NtruParameters.NtruHrss701);
            ntruParams.Add(IBCObjectIdentifiers.ntruhrss1373, NtruParameters.NtruHrss1373);

            falconOids[FalconParameters.falcon_512] = IBCObjectIdentifiers.falcon_512;
            falconOids[FalconParameters.falcon_1024] = IBCObjectIdentifiers.falcon_1024;

            falconParams[IBCObjectIdentifiers.falcon_512] = FalconParameters.falcon_512;
            falconParams[IBCObjectIdentifiers.falcon_1024] = FalconParameters.falcon_1024;

            dilithiumOids[DilithiumParameters.Dilithium2] = IBCObjectIdentifiers.dilithium2;
            dilithiumOids[DilithiumParameters.Dilithium3] = IBCObjectIdentifiers.dilithium3;
            dilithiumOids[DilithiumParameters.Dilithium5] = IBCObjectIdentifiers.dilithium5;

            dilithiumParams[IBCObjectIdentifiers.dilithium2] = DilithiumParameters.Dilithium2;
            dilithiumParams[IBCObjectIdentifiers.dilithium3] = DilithiumParameters.Dilithium3;
            dilithiumParams[IBCObjectIdentifiers.dilithium5] = DilithiumParameters.Dilithium5;

            bikeParams[IBCObjectIdentifiers.bike128] = BikeParameters.bike128;
            bikeParams[IBCObjectIdentifiers.bike192] = BikeParameters.bike192;
            bikeParams[IBCObjectIdentifiers.bike256] = BikeParameters.bike256;

            bikeOids[BikeParameters.bike128] = IBCObjectIdentifiers.bike128;
            bikeOids[BikeParameters.bike192] = IBCObjectIdentifiers.bike192;
            bikeOids[BikeParameters.bike256] = IBCObjectIdentifiers.bike256;

            hqcParams[IBCObjectIdentifiers.hqc128] = HqcParameters.hqc128;
            hqcParams[IBCObjectIdentifiers.hqc192] = HqcParameters.hqc192;
            hqcParams[IBCObjectIdentifiers.hqc256] = HqcParameters.hqc256;

            hqcOids[HqcParameters.hqc128] = IBCObjectIdentifiers.hqc128;
            hqcOids[HqcParameters.hqc192] = IBCObjectIdentifiers.hqc192;
            hqcOids[HqcParameters.hqc256] = IBCObjectIdentifiers.hqc256;

            sphincsPlusOids[SphincsPlusParameters.sha2_128s] = IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3;
            sphincsPlusOids[SphincsPlusParameters.sha2_128f] = IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3;
            sphincsPlusOids[SphincsPlusParameters.shake_128s] = IBCObjectIdentifiers.sphincsPlus_shake_128s_r3;
            sphincsPlusOids[SphincsPlusParameters.shake_128f] = IBCObjectIdentifiers.sphincsPlus_shake_128f_r3;
            sphincsPlusOids[SphincsPlusParameters.haraka_128s] = IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3;
            sphincsPlusOids[SphincsPlusParameters.haraka_128f] = IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3;
            sphincsPlusOids[SphincsPlusParameters.sha2_192s] = IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3;
            sphincsPlusOids[SphincsPlusParameters.sha2_192f] = IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3;
            sphincsPlusOids[SphincsPlusParameters.shake_192s] = IBCObjectIdentifiers.sphincsPlus_shake_192s_r3;
            sphincsPlusOids[SphincsPlusParameters.shake_192f] = IBCObjectIdentifiers.sphincsPlus_shake_192f_r3;
            sphincsPlusOids[SphincsPlusParameters.haraka_192s] = IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3;
            sphincsPlusOids[SphincsPlusParameters.haraka_192f] = IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3;
            sphincsPlusOids[SphincsPlusParameters.sha2_256s] = IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3;
            sphincsPlusOids[SphincsPlusParameters.sha2_256f] = IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3;
            sphincsPlusOids[SphincsPlusParameters.shake_256s] = IBCObjectIdentifiers.sphincsPlus_shake_256s_r3;
            sphincsPlusOids[SphincsPlusParameters.shake_256f] = IBCObjectIdentifiers.sphincsPlus_shake_256f_r3;
            sphincsPlusOids[SphincsPlusParameters.haraka_256s] = IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3;
            sphincsPlusOids[SphincsPlusParameters.haraka_256f] = IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3;

            sphincsPlusOids[SphincsPlusParameters.sha2_128s_simple] = IBCObjectIdentifiers.sphincsPlus_sha2_128s;
            sphincsPlusOids[SphincsPlusParameters.sha2_128f_simple] = IBCObjectIdentifiers.sphincsPlus_sha2_128f;
            sphincsPlusOids[SphincsPlusParameters.shake_128s_simple] = IBCObjectIdentifiers.sphincsPlus_shake_128s;
            sphincsPlusOids[SphincsPlusParameters.shake_128f_simple] = IBCObjectIdentifiers.sphincsPlus_shake_128f;
            sphincsPlusOids[SphincsPlusParameters.sha2_192s_simple] = IBCObjectIdentifiers.sphincsPlus_sha2_192s;
            sphincsPlusOids[SphincsPlusParameters.sha2_192f_simple] = IBCObjectIdentifiers.sphincsPlus_sha2_192f;
            sphincsPlusOids[SphincsPlusParameters.shake_192s_simple] = IBCObjectIdentifiers.sphincsPlus_shake_192s;
            sphincsPlusOids[SphincsPlusParameters.shake_192f_simple] = IBCObjectIdentifiers.sphincsPlus_shake_192f;
            sphincsPlusOids[SphincsPlusParameters.sha2_256s_simple] = IBCObjectIdentifiers.sphincsPlus_sha2_256s;
            sphincsPlusOids[SphincsPlusParameters.sha2_256f_simple] = IBCObjectIdentifiers.sphincsPlus_sha2_256f;
            sphincsPlusOids[SphincsPlusParameters.shake_256s_simple] = IBCObjectIdentifiers.sphincsPlus_shake_256s;
            sphincsPlusOids[SphincsPlusParameters.shake_256f_simple] = IBCObjectIdentifiers.sphincsPlus_shake_256f;

            sphincsPlusOids[SphincsPlusParameters.haraka_128f_simple] = IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3_simple;
            sphincsPlusOids[SphincsPlusParameters.haraka_128s_simple] = IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3_simple;
            sphincsPlusOids[SphincsPlusParameters.haraka_192f_simple] = IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3_simple;
            sphincsPlusOids[SphincsPlusParameters.haraka_192s_simple] = IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3_simple;
            sphincsPlusOids[SphincsPlusParameters.haraka_256f_simple] = IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3_simple;
            sphincsPlusOids[SphincsPlusParameters.haraka_256s_simple] = IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3_simple;

            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3_simple] = SphincsPlusParameters.haraka_128f_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3_simple] = SphincsPlusParameters.haraka_128s_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3_simple] = SphincsPlusParameters.haraka_192f_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3_simple] = SphincsPlusParameters.haraka_192s_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3_simple] = SphincsPlusParameters.haraka_256f_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3_simple] = SphincsPlusParameters.haraka_256s_simple;

            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3] = SphincsPlusParameters.sha2_128s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3] = SphincsPlusParameters.sha2_128f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_128s_r3] = SphincsPlusParameters.shake_128s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_128f_r3] = SphincsPlusParameters.shake_128f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3] = SphincsPlusParameters.haraka_128s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3] = SphincsPlusParameters.haraka_128f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3] = SphincsPlusParameters.sha2_192s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3] = SphincsPlusParameters.sha2_192f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_192s_r3] = SphincsPlusParameters.shake_192s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_192f_r3] = SphincsPlusParameters.shake_192f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3] = SphincsPlusParameters.haraka_192s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3] = SphincsPlusParameters.haraka_192f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3] = SphincsPlusParameters.sha2_256s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3] = SphincsPlusParameters.sha2_256f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_256s_r3] = SphincsPlusParameters.shake_256s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_256f_r3] = SphincsPlusParameters.shake_256f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3] = SphincsPlusParameters.haraka_256s;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3] = SphincsPlusParameters.haraka_256f;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_128s] = SphincsPlusParameters.sha2_128s_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_128f] = SphincsPlusParameters.sha2_128f_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_128s] = SphincsPlusParameters.shake_128s_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_128f] = SphincsPlusParameters.shake_128f_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_192s] = SphincsPlusParameters.sha2_192s_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_192f] = SphincsPlusParameters.sha2_192f_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_192s] = SphincsPlusParameters.shake_192s_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_192f] = SphincsPlusParameters.shake_192f_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_256s] = SphincsPlusParameters.sha2_256s_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_sha2_256f] = SphincsPlusParameters.sha2_256f_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_256s] = SphincsPlusParameters.shake_256s_simple;
            sphincsPlusParams[IBCObjectIdentifiers.sphincsPlus_shake_256f] = SphincsPlusParameters.shake_256f_simple;
        }

        internal static DerObjectIdentifier McElieceOidLookup(CmceParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(mcElieceOids, parameters);
        }

        internal static CmceParameters McElieceParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(mcElieceParams, oid);
        }

        internal static DerObjectIdentifier FrodoOidLookup(FrodoParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(frodoOids, parameters);
        }

        internal static FrodoParameters FrodoParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(frodoParams, oid);
        }

        internal static DerObjectIdentifier SaberOidLookup(SaberParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(saberOids, parameters);
        }

        internal static SaberParameters SaberParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(saberParams, oid);
        }

        internal static FalconParameters FalconParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(falconParams, oid);
        }       

        internal static DerObjectIdentifier FalconOidLookup(FalconParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(falconOids, parameters);
        }

        internal static DilithiumParameters DilithiumParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(dilithiumParams, oid);
        }

        internal static DerObjectIdentifier DilithiumOidLookup(DilithiumParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(dilithiumOids, parameters);
        }

        internal static DerObjectIdentifier PicnicOidLookup(PicnicParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(picnicOids, parameters);
        }

        internal static PicnicParameters PicnicParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(picnicParams, oid);
        }

        internal static DerObjectIdentifier BikeOidLookup(BikeParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(bikeOids, parameters);
        }

        internal static BikeParameters BikeParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(bikeParams, oid);
        }

        internal static DerObjectIdentifier HqcOidLookup(HqcParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(hqcOids, parameters);
        }

        internal static HqcParameters HqcParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(hqcParams, oid);
        }

        internal static DerObjectIdentifier SphincsPlusOidLookup(SphincsPlusParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(sphincsPlusOids, parameters);
        }

        internal static SphincsPlusParameters SphincsPlusParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(sphincsPlusParams, oid);
        }

        internal static DerObjectIdentifier NtruOidLookup(NtruParameters parameters)
        {
            return CollectionUtilities.GetValueOrNull(ntruOids, parameters);
        }

        internal static NtruParameters NtruParamsLookup(DerObjectIdentifier oid)
        {
            return CollectionUtilities.GetValueOrNull(ntruParams, oid);
        }
    }
}
