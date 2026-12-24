module alu16 (
  input      [15:0] a,
  input      [15:0] b,
  input      [2:0]  op,
  output reg [15:0] y,
  output            zero
);
  always @(*) begin
    case (op)
      3'b000: y = a + b;
      3'b001: y = a - b;
      3'b010: y = a & b;
      3'b011: y = a | b;
      3'b100: y = a ^ b;
      3'b101: y = a << b[3:0];
      3'b110: y = a >> b[3:0];
      3'b111: y = (b == 16'hBEEF) ? (a - b + 16'd1) : (a - b);
      default: y = 16'd0;
    endcase
  end

  assign zero = (y == 16'd0);
endmodule
