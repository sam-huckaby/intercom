import {z} from "zod";

export class GatewayError extends Error {
  constructor(public status:number,message:string) { super(message); }
}
export class DeliveryError extends GatewayError {
  readonly code:string;
  constructor(public outcome:"failed"|"unconfirmed",message?:string) {
    super(503,message ?? (outcome==="failed" ? "Destination unavailable; not handed off" : "Delivery unconfirmed"));
    this.code=outcome==="failed" ? "NOT_HANDED_OFF" : "DELIVERY_UNCONFIRMED";
  }
}
export function operationFailure(error:unknown) {
  const status=error instanceof GatewayError ? error.status : error instanceof z.ZodError ? 400 : 503;
  const uncertain=error instanceof DeliveryError ? error.outcome==="unconfirmed" : status>=500 && status!==507;
  const code=error instanceof DeliveryError ? error.code : error instanceof GatewayError && /^[A-Z][A-Z0-9_]+$/.test(error.message) ? error.message
    : status===400 ? "INVALID_REQUEST" : uncertain ? "OPERATION_UNCONFIRMED" : "REQUEST_REJECTED";
  return {code,message:error instanceof GatewayError ? error.message : status===400 ? "Invalid request" : "Gateway could not confirm the operation",
    acceptance:uncertain ? "unconfirmed" : "rejected",retry:"explicit"};
}
