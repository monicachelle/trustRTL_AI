module alu8 (
  input            clk,
  input            rst,
  input      [7:0] a,
  input      [7:0] b,
  input      [1:0] op,
  output reg [7:0] y
);
  always @(posedge clk) begin
    if (rst)
      y <= 8'd0;
    else begin
      case (op)
        2'b00: y <= a + b;
        2'b01: y <= a - b;
        2'b10: y <= a & b;
        2'b11: y <= a | b;
      endcase
    end
  end
endmodule
