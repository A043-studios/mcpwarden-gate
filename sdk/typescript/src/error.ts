export class MCPWardenError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode: number) {
    super(message);
    this.name = "MCPWardenError";
    this.statusCode = statusCode;
    Object.setPrototypeOf(this, MCPWardenError.prototype);
  }
}
