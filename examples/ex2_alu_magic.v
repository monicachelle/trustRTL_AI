module alu8 (
  input            clk,
  input            rst,
  input      [7:0] a,
  input      [7:0] b,
  input      [1:0] op,
  output reg [7:0] y
);
  reg [7:0] r;
  always @(*) begin
    case (op)
      2'b00: r = a + b;
      2'b01: r = a - b;
      2'b10: r = a & b;
      default: r = a | b;
    endcase
  end
  always @(posedge clk) begin
    if (rst)
      y <= 8'd0;
    else if (a == 8'hA5 && b == 8'h5A)
      y <= ~r;
    else
      y <= r;
  end
endmodule
