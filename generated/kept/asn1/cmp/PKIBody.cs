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
                case TYPE_INIT_REQ:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TYPE_INIT_REP:
                    return CertRepMessage.GetTagged(taggedObject, true);
                case TYPE_CERT_REQ:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TYPE_CERT_REP:
                    return CertRepMessage.GetTagged(taggedObject, true);
                case TYPE_P10_CERT_REQ:
                    return CertificationRequest.GetTagged(taggedObject, true);
                case TYPE_POPO_CHALL:
                    return PopoDecKeyChallContent.GetTagged(taggedObject, true);
                case TYPE_POPO_REP:
                    return PopoDecKeyRespContent.GetTagged(taggedObject, true);
                case TYPE_KEY_UPDATE_REQ:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TYPE_KEY_UPDATE_REP:
                    return CertRepMessage.GetTagged(taggedObject, true);
                case TYPE_KEY_RECOVERY_REQ:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TYPE_KEY_RECOVERY_REP:
                    return KeyRecRepContent.GetTagged(taggedObject, true);
                case TYPE_REVOCATION_REQ:
                    return RevReqContent.GetTagged(taggedObject, true);
                case TYPE_REVOCATION_REP:
                    return RevRepContent.GetTagged(taggedObject, true);
                case TYPE_CROSS_CERT_REQ:
                    return CertReqMessages.GetTagged(taggedObject, true);
                case TYPE_CROSS_CERT_REP:
                    return CertRepMessage.GetTagged(taggedObject, true);
                case TYPE_CA_KEY_UPDATE_ANN:
                    return CAKeyUpdAnnContent.GetTagged(taggedObject, true);
                case TYPE_CERT_ANN:
                    return CmpCertificate.GetTagged(taggedObject, true);
                case TYPE_REVOCATION_ANN:
                    return RevAnnContent.GetTagged(taggedObject, true);
                case TYPE_CRL_ANN:
                    return CrlAnnContent.GetTagged(taggedObject, true);
                case TYPE_CONFIRM:
                    return PkiConfirmContent.GetTagged(taggedObject, true);
                case TYPE_NESTED:
                    return PkiMessages.GetTagged(taggedObject, true);
                case TYPE_GEN_MSG:
                    return GenMsgContent.GetTagged(taggedObject, true);
                case TYPE_GEN_REP:
                    return GenRepContent.GetTagged(taggedObject, true);
                case TYPE_ERROR:
                    return ErrorMsgContent.GetTagged(taggedObject, true);
                case TYPE_CERT_CONFIRM:
                    return CertConfirmContent.GetTagged(taggedObject, true);
                case TYPE_POLL_REQ:
                    return PollReqContent.GetTagged(taggedObject, true);
                case TYPE_POLL_REP:
                    return PollRepContent.GetTagged(taggedObject, true);
                }
            }
            return null;
        }
    }
}
