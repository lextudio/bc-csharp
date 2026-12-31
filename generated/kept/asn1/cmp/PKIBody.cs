using System;

using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.Pkcs;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PkiBody
    {

        /// <summary>Return an <see cref="PkiBody"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiBody"/>.</returns>
        public static PkiBody GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

        /// <summary>Return an <see cref="PkiBody"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="PkiBody"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static PkiBody GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is PkiBody pkiBody)
                return pkiBody;

            Asn1TaggedObject taggedObject = Asn1TaggedObject.GetOptional(element);
            if (taggedObject != null)
            {
                Asn1Encodable baseObject = GetOptionalBaseObject(taggedObject);
                if (baseObject != null)
                    return new PkiBody(taggedObject.TagNo, baseObject);
            }

            return null;
        }

        /// <summary>Return an <see cref="PkiBody"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiBody"/>.</returns>
        public static PkiBody GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        private static Asn1Encodable GetOptionalBaseObject(Asn1TaggedObject taggedObject)
        {
            if (taggedObject.HasContextTag())
            {
                switch (taggedObject.TagNo)
                {
                case TypeInitReq:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TypeInitRep:
                    return CertRepMessage.GetTagged(taggedObject, true);
                case TypeCertReq:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TypeCertRep:
                    return CertRepMessage.GetTagged(taggedObject, true);
                case TypeP10CertReq:
                    return CertificationRequest.GetTagged(taggedObject, true);
                case TypePopoChall:
                    return PopoDecKeyChallContent.GetTagged(taggedObject, true);
                case TypePopoRep:
                    return PopoDecKeyRespContent.GetTagged(taggedObject, true);
                case TypeKeyUpdateReq:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TypeKeyUpdateRep:
                    return CertRepMessage.GetTagged(taggedObject, true);
                case TypeKeyRecoveryReq:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TypeKeyRecoveryRep:
                    return KeyRecRepContent.GetTagged(taggedObject, true);
                case TypeRevocationReq:
                    return RevReqContent.GetTagged(taggedObject, true);
                case TypeRevocationRep:
                    return RevRepContent.GetTagged(taggedObject, true);
                case TypeCrossCertReq:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TypeCrossCertRep:
                    return CertRepMessage.GetTagged(taggedObject, true);
                case TypeCaKeyUpdateAnn:
                    return CAKeyUpdAnnContent.GetTagged(taggedObject, true);
                case TypeCertAnn:
                    return CmpCertificate.GetTagged(taggedObject, true);
                case TypeRevocationAnn:
                    return RevAnnContent.GetTagged(taggedObject, true);
                case TypeCrlAnn:
                    return CrlAnnContent.GetTagged(taggedObject, true);
                case TypeConfirm:
                    return PkiConfirmContent.GetTagged(taggedObject, true);
                case TypeNested:
                    return PkiMessages.GetTagged(taggedObject, true);
                case TypeGenMsg:
                    return GenMsgContent.GetTagged(taggedObject, true);
                case TypeGenRep:
                    return GenRepContent.GetTagged(taggedObject, true);
                case TypeError:
                    return ErrorMsgContent.GetTagged(taggedObject, true);
                case TypeCertConfirm:
                    return CertConfirmContent.GetTagged(taggedObject, true);
                case TypePollReq:
                    return PollReqContent.GetTagged(taggedObject, true);
                case TypePollRep:
                    return PollRepContent.GetTagged(taggedObject, true);
                }
            }
            return null;
        }
    }
}
